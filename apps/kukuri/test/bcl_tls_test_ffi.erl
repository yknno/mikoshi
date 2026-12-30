-module(bcl_tls_test_ffi).

-export([generate_cert_bundle/1,
         start_tls_server/4,
         await_request/2,
         stop_tls_server/1,
         start_tcp_stall_server/0,
         stop_tcp_server/1,
         start_mock_dns_server/0,
         stop_mock_dns_server/1,
         unused_loopback_port/0]).

%% Generates an ephemeral self-signed CA and a leaf certificate signed by that CA
%% with the given OpenSSL subjectAltName (e.g. <<"DNS:rp.example.test,IP:127.0.0.1">>).
%% Returns {ok, {CaDer, LeafCertDer, LeafKeyTuple}} where LeafKeyTuple is suitable
%% for ssl:listen {key, ...}.
generate_cert_bundle(SanBin) when is_binary(SanBin) ->
    Id = integer_to_list(erlang:unique_integer([positive, monotonic])),
    Dir = "/tmp/kukuri_bcl_tls_" ++ Id,
    ok = filelib:ensure_dir(filename:join(Dir, "placeholder")),
    try
        CaKey = filename:join(Dir, "ca.key"),
        CaCert = filename:join(Dir, "ca.pem"),
        LeafKey = filename:join(Dir, "leaf.key"),
        LeafCsr = filename:join(Dir, "leaf.csr"),
        LeafExt = filename:join(Dir, "leaf.ext"),
        LeafCert = filename:join(Dir, "leaf.pem"),
        ExtContent = "basicConstraints=CA:FALSE\n"
            ++ "keyUsage=digitalSignature,keyEncipherment\n"
            ++ "extendedKeyUsage=serverAuth\n"
            ++ "subjectAltName=" ++ binary_to_list(SanBin) ++ "\n",
        ok = file:write_file(LeafExt, ExtContent),
        ok = run_cmd("openssl genrsa -out " ++ CaKey ++ " 2048 2>/dev/null"),
        ok = run_cmd("openssl req -x509 -new -nodes -key " ++ CaKey
                     ++ " -sha256 -days 2 -subj /CN=kukuri-test-ca -out " ++ CaCert
                     ++ " 2>/dev/null"),
        ok = run_cmd("openssl genrsa -out " ++ LeafKey ++ " 2048 2>/dev/null"),
        ok = run_cmd("openssl req -new -key " ++ LeafKey
                     ++ " -subj /CN=kukuri-test-leaf -out " ++ LeafCsr
                     ++ " 2>/dev/null"),
        ok = run_cmd("openssl x509 -req -in " ++ LeafCsr
                     ++ " -CA " ++ CaCert ++ " -CAkey " ++ CaKey
                     ++ " -CAcreateserial -out " ++ LeafCert
                     ++ " -days 2 -sha256 -extfile " ++ LeafExt
                     ++ " 2>/dev/null"),
        {ok, CaPem} = file:read_file(CaCert),
        {ok, LeafPem} = file:read_file(LeafCert),
        {ok, KeyPem} = file:read_file(LeafKey),
        [{'Certificate', CaDer, not_encrypted}] = public_key:pem_decode(CaPem),
        [{'Certificate', LeafDer, not_encrypted}] = public_key:pem_decode(LeafPem),
        [{KeyType, KeyDer, not_encrypted} | _] = public_key:pem_decode(KeyPem),
        {ok, {CaDer, LeafDer, {KeyType, KeyDer}}}
    after
        rm_rf(Dir)
    end.

%% Starts a single-accept local TLS server on 127.0.0.1:0.
%% If DelayMs > 0, waits DelayMs after TLS handshake before sending ResponseBin.
%% Returns {ok, {Port, ServerRef, ListenSock}}.
start_tls_server(LeafDer, KeyTuple, ResponseBin, DelayMs)
  when is_binary(LeafDer), is_tuple(KeyTuple), is_binary(ResponseBin), is_integer(DelayMs) ->
    Opts = [
        binary,
        {ip, {127, 0, 0, 1}},
        {active, false},
        {packet, raw},
        {reuseaddr, true},
        {cert, LeafDer},
        {key, KeyTuple},
        {versions, ['tlsv1.3', 'tlsv1.2']},
        {log_level, none}
    ],
    {ok, ListenSock} = ssl:listen(0, Opts),
    {ok, {{127, 0, 0, 1}, Port}} = ssl:sockname(ListenSock),
    Ref = make_ref(),
    Parent = self(),
    _Pid = spawn(fun() ->
        Result = accept_and_respond(ListenSock, ResponseBin, DelayMs),
        Parent ! {bcl_tls_server_done, Ref, Result},
        try ssl:close(ListenSock) catch _:_ -> ok end
    end),
    {ok, {Port, Ref, ListenSock}}.

accept_and_respond(ListenSock, ResponseBin, DelayMs) ->
    case ssl:transport_accept(ListenSock, 5000) of
        {error, Reason} ->
            {error, iolist_to_binary(io_lib:format("~0p", [Reason]))};
        {ok, TransportSock} ->
            case ssl:handshake(TransportSock, 5000) of
                {error, Reason} ->
                    try ssl:close(TransportSock) catch _:_ -> ok end,
                    {error, iolist_to_binary(io_lib:format("~0p", [Reason]))};
                {ok, SslSock} ->
                    try
                        SniBin = case ssl:connection_information(SslSock, [sni_hostname]) of
                            {ok, [{sni_hostname, Host}]} when is_list(Host) ->
                                {some, list_to_binary(Host)};
                            _ ->
                                none
                        end,
                        ReqBin = recv_until_done(SslSock, <<>>),
                        case DelayMs > 0 of
                            true ->
                                timer:sleep(DelayMs);
                            false ->
                                ok
                        end,
                        case ResponseBin of
                            <<>> -> ok;
                            _ -> _ = ssl:send(SslSock, ResponseBin)
                        end,
                        {ok, {SniBin, ReqBin}}
                    after
                        try ssl:close(SslSock) catch _:_ -> ok end
                    end
            end
    end.

recv_until_done(Sock, Acc) ->
    case binary:match(Acc, <<"\r\n\r\n">>) of
        {Pos, 4} ->
            HeaderEnd = Pos + 4,
            HeaderBin = binary:part(Acc, 0, HeaderEnd),
            BodySoFar = binary:part(Acc, HeaderEnd, byte_size(Acc) - HeaderEnd),
            Expected = parse_content_length(HeaderBin),
            case byte_size(BodySoFar) >= Expected of
                true -> Acc;
                false ->
                    case ssl:recv(Sock, 0, 1000) of
                        {ok, More} -> recv_until_done(Sock, <<Acc/binary, More/binary>>);
                        _ -> Acc
                    end
            end;
        nomatch ->
            case ssl:recv(Sock, 0, 1000) of
                {ok, More} -> recv_until_done(Sock, <<Acc/binary, More/binary>>);
                _ -> Acc
            end
    end.

parse_content_length(HeaderBin) ->
    Lines = binary:split(HeaderBin, <<"\r\n">>, [global]),
    find_cl(Lines).

find_cl([]) ->
    0;
find_cl([Line | Rest]) ->
    Lower = string:lowercase(Line),
    case Lower of
        <<"content-length:", Val/binary>> ->
            Trimmed = string:trim(Val),
            case string:to_integer(Trimmed) of
                {N, _} when N >= 0 -> N;
                _ -> 0
            end;
        _ ->
            find_cl(Rest)
    end.

await_request({_Port, Ref, _ListenSock}, TimeoutMs) ->
    receive
        {bcl_tls_server_done, Ref, Result} ->
            Result
    after TimeoutMs ->
        {error, <<"await_request_timeout">>}
    end.

stop_tls_server({_Port, _Ref, ListenSock}) ->
    try ssl:close(ListenSock) catch _:_ -> ok end,
    nil.

%% Starts a plain TCP listener on 127.0.0.1:0 that accepts one connection and
%% holds it open without performing a TLS handshake, for testing shared connect
%% + handshake deadlines.
start_tcp_stall_server() ->
    {ok, ListenSock} = gen_tcp:listen(0, [
        binary,
        {ip, {127, 0, 0, 1}},
        {active, false},
        {reuseaddr, true}
    ]),
    {ok, Port} = inet:port(ListenSock),
    _Pid = spawn(fun() ->
        case gen_tcp:accept(ListenSock, 5000) of
            {ok, ClientSock} ->
                receive
                    stop -> ok
                after 2000 -> ok
                end,
                try gen_tcp:close(ClientSock) catch _:_ -> ok end;
            {error, _} ->
                ok
        end,
        try gen_tcp:close(ListenSock) catch _:_ -> ok end
    end),
    {Port, ListenSock}.

stop_tcp_server({_Port, ListenSock}) ->
    try gen_tcp:close(ListenSock) catch _:_ -> ok end,
    nil.

%% Starts an ephemeral local UDP DNS server on 127.0.0.1:0 supporting:
%%   - blackhole-*.example.test: drop all A/AAAA packets
%%   - healthy.example.test: immediate A 93.184.216.34, NODATA AAAA
%%   - v4only-drop-v6.example.test: immediate A 93.184.216.34, drop AAAA
%%   - slow-v4.example.test: immediate AAAA 2606:2800:220:1::1, delayed A (220ms)
%%   - slow-recursive.example.test: A 93.184.216.34 and NODATA AAAA, both delayed 1200ms
start_mock_dns_server() ->
    {ok, Sock} = gen_udp:open(0, [
        binary,
        {ip, {127, 0, 0, 1}},
        {active, false},
        {reuseaddr, true}
    ]),
    {ok, Port} = inet:port(Sock),
    _Pid = spawn(fun() -> mock_dns_loop(Sock) end),
    {Port, Sock}.

mock_dns_loop(Sock) ->
    case gen_udp:recv(Sock, 0) of
        {ok, {FromIp, FromPort, Packet}} ->
            handle_mock_dns_packet(Sock, FromIp, FromPort, Packet),
            mock_dns_loop(Sock);
        {error, closed} ->
            ok;
        {error, _} ->
            ok
    end.

handle_mock_dns_packet(Sock, FromIp, FromPort, Packet) ->
    case inet_dns:decode(Packet) of
        {ok, Msg} ->
            Hdr = inet_dns:msg(Msg, header),
            Id = inet_dns:header(Hdr, id),
            case inet_dns:msg(Msg, qdlist) of
                [Q | _] ->
                    DomainRaw = inet_dns:dns_query(Q, domain),
                    Domain = string:lowercase(string:trim(DomainRaw, trailing, ".")),
                    QType = inet_dns:dns_query(Q, type),
                    case {Domain, QType} of
                        {"healthy.example.test", a} ->
                            send_dns_reply(Sock, FromIp, FromPort, Id, Q, [
                                make_a_rr(DomainRaw, {93, 184, 216, 34})
                            ]);
                        {"healthy.example.test", aaaa} ->
                            send_dns_reply(Sock, FromIp, FromPort, Id, Q, []);
                        {"v4only-drop-v6.example.test", a} ->
                            send_dns_reply(Sock, FromIp, FromPort, Id, Q, [
                                make_a_rr(DomainRaw, {93, 184, 216, 34})
                            ]);
                        {"v4only-drop-v6.example.test", aaaa} ->
                            ok;
                        {"slow-v4.example.test", aaaa} ->
                            send_dns_reply(Sock, FromIp, FromPort, Id, Q, [
                                make_aaaa_rr(DomainRaw, {16#2606, 16#2800, 16#220, 1, 0, 0, 0, 1})
                            ]);
                        {"slow-v4.example.test", a} ->
                            spawn(fun() ->
                                timer:sleep(220),
                                send_dns_reply(Sock, FromIp, FromPort, Id, Q, [
                                    make_a_rr(DomainRaw, {93, 184, 216, 34})
                                ])
                            end);
                        {"slow-recursive.example.test", _} ->
                            Answers = case QType of
                                a -> [make_a_rr(DomainRaw, {93, 184, 216, 34})];
                                _ -> []
                            end,
                            spawn(fun() ->
                                timer:sleep(1200),
                                send_dns_reply(Sock, FromIp, FromPort, Id, Q, Answers)
                            end);
                        _ ->
                            %% blackhole-*.example.test and unknown names drop silently.
                            ok
                    end;
                _ ->
                    ok
            end;
        _ ->
            ok
    end.

make_a_rr(Domain, IpTuple) ->
    inet_dns:make_rr([{domain, Domain}, {type, a}, {class, in}, {ttl, 60}, {data, IpTuple}]).

make_aaaa_rr(Domain, IpTuple) ->
    inet_dns:make_rr([{domain, Domain}, {type, aaaa}, {class, in}, {ttl, 60}, {data, IpTuple}]).

send_dns_reply(Sock, FromIp, FromPort, Id, Q, Answers) ->
    ReplyHdr = inet_dns:make_header([
        {id, Id},
        {qr, true},
        {opcode, query},
        {aa, true},
        {rd, true},
        {ra, true},
        {rcode, 0}
    ]),
    ReplyMsg = inet_dns:make_msg([
        {header, ReplyHdr},
        {qdlist, [Q]},
        {anlist, Answers}
    ]),
    try gen_udp:send(Sock, FromIp, FromPort, inet_dns:encode(ReplyMsg)) catch _:_ -> ok end.

stop_mock_dns_server({_Port, Sock}) ->
    try gen_udp:close(Sock) catch _:_ -> ok end,
    nil.

unused_loopback_port() ->
    {ok, Sock} = gen_tcp:listen(0, [{ip, {127, 0, 0, 1}}, {reuseaddr, true}]),
    {ok, Port} = inet:port(Sock),
    ok = gen_tcp:close(Sock),
    Port.

run_cmd(Cmd) ->
    case os:cmd(Cmd ++ " && echo __OK__") of
        Out ->
            case string:find(Out, "__OK__") of
                nomatch -> {error, Out};
                _ -> ok
            end
    end.

rm_rf(Dir) ->
    case file:list_dir(Dir) of
        {ok, Files} ->
            lists:foreach(fun(F) ->
                Path = filename:join(Dir, F),
                _ = file:delete(Path)
            end, Files),
            _ = file:del_dir(Dir);
        _ ->
            ok
    end.
