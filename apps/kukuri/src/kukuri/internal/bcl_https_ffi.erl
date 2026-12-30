-module(bcl_https_ffi).

-export([getaddrs_v4/2,
         getaddrs_v6/2,
         resolve_v4_with_nameserver/4,
         resolve_v6_with_nameserver/4,
         system_cacerts/0,
         connect/6,
         send/2,
         recv/2,
         close/1,
         monotonic_ms/0]).

getaddrs_v4(HostBin, TimeoutMs) ->
    resolve_family(HostBin, inet, a, TimeoutMs, default).

getaddrs_v6(HostBin, TimeoutMs) ->
    resolve_family(HostBin, inet6, aaaa, TimeoutMs, default).

resolve_v4_with_nameserver(HostBin, TimeoutMs, NsIpBin, NsPort) ->
    resolve_with_ns(HostBin, inet, a, TimeoutMs, NsIpBin, NsPort).

resolve_v6_with_nameserver(HostBin, TimeoutMs, NsIpBin, NsPort) ->
    resolve_with_ns(HostBin, inet6, aaaa, TimeoutMs, NsIpBin, NsPort).

resolve_with_ns(HostBin, Family, RrType, TimeoutMs, NsIpBin, NsPort)
  when is_binary(NsIpBin), is_integer(NsPort), NsPort >= 1, NsPort =< 65535 ->
    case inet:parse_strict_address(binary_to_list(NsIpBin)) of
        {ok, NsTuple} ->
            resolve_family(HostBin, Family, RrType, TimeoutMs, {ns, NsTuple, NsPort});
        {error, _} ->
            {error, <<"invalid_nameserver">>}
    end;
resolve_with_ns(_, _, _, _, _, _) ->
    {error, <<"invalid_nameserver">>}.

resolve_family(HostBin, Family, RrType, TimeoutMs, CustomNs)
  when is_binary(HostBin), is_integer(TimeoutMs) ->
    case is_valid_host_bin(HostBin) of
        false ->
            {error, <<"invalid_hostname">>};
        true ->
            case TimeoutMs =< 0 of
                true ->
                    {error, <<"timeout">>};
                false ->
                    HostStr = binary_to_list(HostBin),
                    case CustomNs of
                        default ->
                            case lookup_hosts_file(HostStr, Family) of
                                {ok, HostIps} ->
                                    {ok, HostIps};
                                none ->
                                    query_inet_res(HostStr, RrType, TimeoutMs, [])
                            end;
                        {ns, NsTuple, NsPort} ->
                            query_inet_res(
                              HostStr,
                              RrType,
                              TimeoutMs,
                              [{nameservers, [{NsTuple, NsPort}]}]
                            )
                    end
            end
    end;
resolve_family(_, _, _, _, _) ->
    {error, <<"invalid_hostname">>}.

lookup_hosts_file(HostStr, Family) ->
    try inet_hosts:gethostbyname(HostStr, Family) of
        {ok, {hostent, _, _, Family, _, Addrs}} when is_list(Addrs), Addrs =/= [] ->
            {ok, dedup([ip_to_bin(A) || A <- Addrs], [])};
        _ ->
            none
    catch
        _:_ ->
            none
    end.

query_inet_res(HostStr, RrType, TimeoutMs, ExtraOpts) ->
    FqdnStr = case lists:member($., HostStr) andalso lists:last(HostStr) =/= $. of
        true -> HostStr ++ ".";
        false -> HostStr
    end,
    %% With two tries, inet_res waits QueryTimeout/2 and then QueryTimeout per
    %% name server. 3000 waits 1.5s first, long enough for an uncached recursive
    %% lookup, yet still moves on from a dead first name server in time.
    QueryTimeout = max(100, min(TimeoutMs, 3000)),
    Opts = [{retry, 2}, {timeout, QueryTimeout} | ExtraOpts],
    try inet_res:resolve(FqdnStr, in, RrType, Opts, TimeoutMs) of
        {ok, DnsRec} ->
            AnList = inet_dns:msg(DnsRec, anlist),
            Ips = [
                ip_to_bin(inet_dns:rr(RR, data))
                || RR <- AnList,
                   inet_dns:rr(RR, type) =:= RrType
            ],
            {ok, dedup(Ips, [])};
        {error, timeout} ->
            {error, <<"timeout">>};
        {error, nxdomain} ->
            {error, <<"nxdomain">>};
        {error, {nxdomain, _}} ->
            {error, <<"nxdomain">>};
        {error, {Reason, _}} ->
            {error, format_reason(Reason)};
        {error, Reason} ->
            {error, format_reason(Reason)}
    catch
        Class:Reason ->
            {error, format_reason({Class, Reason})}
    end.

system_cacerts() ->
    try public_key:cacerts_get() of
        Certs when is_list(Certs), Certs =/= [] ->
            {ok, Certs};
        [] ->
            {error, <<"empty_system_cacerts">>};
        Other ->
            {error, format_reason(Other)}
    catch
        Class:Reason ->
            {error, format_reason({Class, Reason})}
    end.

connect(IpBin, Port, TlsServerNameBin, IsDnsName, DerCacerts, TimeoutMs)
  when is_binary(IpBin),
       is_integer(Port),
       is_binary(TlsServerNameBin),
       is_boolean(IsDnsName),
       is_list(DerCacerts),
       is_integer(TimeoutMs) ->
    case Port >= 1 andalso Port =< 65535 andalso TimeoutMs > 0 andalso DerCacerts =/= [] of
        false ->
            {error, {conn_failed, <<"invalid_connect_args">>}};
        true ->
            case inet:parse_strict_address(binary_to_list(IpBin)) of
                {error, _} ->
                    {error, {conn_failed, <<"invalid_ip_address">>}};
                {ok, IpTuple} ->
                    Family = case tuple_size(IpTuple) of
                        4 -> inet;
                        8 -> inet6
                    end,
                    case build_sni_and_ref_id(TlsServerNameBin, IsDnsName, IpTuple) of
                        {error, ReasonBin} ->
                            {error, {tls_failed, ReasonBin}};
                        {ok, SniOpt, RefId} ->
                            DeadlineMs = erlang:monotonic_time(millisecond) + TimeoutMs,
                            TcpOpts = [
                                binary,
                                {active, false},
                                {packet, raw},
                                Family,
                                {nodelay, true}
                            ],
                            case safe_tcp_connect(IpTuple, Port, TcpOpts, TimeoutMs) of
                                {error, ErrTuple} ->
                                    {error, ErrTuple};
                                {ok, TcpSock} ->
                                    Rem = DeadlineMs - erlang:monotonic_time(millisecond),
                                    case Rem =< 0 of
                                        true ->
                                            try gen_tcp:close(TcpSock) catch _:_ -> ok end,
                                            {error, {timeout, <<"connect_timeout">>}};
                                        false ->
                                            upgrade_to_tls(
                                              TcpSock,
                                              RefId,
                                              SniOpt,
                                              DerCacerts,
                                              Rem
                                            )
                                    end
                            end
                    end
            end
    end;
connect(_, _, _, _, _, _) ->
    {error, {conn_failed, <<"invalid_connect_args">>}}.

safe_tcp_connect(IpTuple, Port, TcpOpts, TimeoutMs) ->
    try gen_tcp:connect(IpTuple, Port, TcpOpts, TimeoutMs) of
        {ok, TcpSock} -> {ok, TcpSock};
        {error, Reason} -> {error, classify_connect_error(Reason)}
    catch
        Class:Reason -> {error, classify_connect_error({Class, Reason})}
    end.

upgrade_to_tls(TcpSock, RefId, SniOpt, DerCacerts, TimeoutMs) ->
    MatchFun = public_key:pkix_verify_hostname_match_fun(https),
    VerifyFun = fun
        (OtpCert, valid_peer, State) ->
            case public_key:pkix_verify_hostname(
                   OtpCert,
                   [RefId],
                   [{match_fun, MatchFun}]
                 ) of
                true -> {valid, State};
                false -> {fail, {bad_cert, hostname_check_failed}}
            end;
        (_OtpCert, valid, State) ->
            {valid, State};
        (_OtpCert, {extension, _}, State) ->
            {unknown, State};
        (_OtpCert, {bad_cert, Reason}, _State) ->
            {fail, {bad_cert, Reason}}
    end,
    TlsOpts = [
        binary,
        {active, false},
        {packet, raw},
        {versions, ['tlsv1.3', 'tlsv1.2']},
        {verify, verify_peer},
        {depth, 4},
        {cacerts, DerCacerts},
        {log_level, none},
        {customize_hostname_check, [{match_fun, MatchFun}]},
        SniOpt,
        {verify_fun, {VerifyFun, []}}
    ],
    try ssl:connect(TcpSock, TlsOpts, TimeoutMs) of
        {ok, SslSock} ->
            {ok, SslSock};
        {error, Reason} ->
            try gen_tcp:close(TcpSock) catch _:_ -> ok end,
            {error, classify_connect_error(Reason)}
    catch
        Class:Reason ->
            try gen_tcp:close(TcpSock) catch _:_ -> ok end,
            {error, classify_connect_error({Class, Reason})}
    end.

send(Sock, DataBin) when is_binary(DataBin) ->
    try ssl:send(Sock, DataBin) of
        ok ->
            {ok, nil};
        {error, timeout} ->
            {error, {timeout, <<"send_timeout">>}};
        {error, etimedout} ->
            {error, {timeout, <<"send_timeout">>}};
        {error, Reason} ->
            {error, {conn_failed, format_reason(Reason)}}
    catch
        Class:Reason ->
            {error, {conn_failed, format_reason({Class, Reason})}}
    end.

recv(_Sock, TimeoutMs) when is_integer(TimeoutMs), TimeoutMs =< 0 ->
    {error, {timeout, <<"recv_timeout">>}};
recv(Sock, TimeoutMs) when is_integer(TimeoutMs) ->
    try ssl:recv(Sock, 0, TimeoutMs) of
        {ok, Bin} when is_binary(Bin) ->
            {ok, {data, Bin}};
        {error, closed} ->
            {ok, closed};
        {error, timeout} ->
            {error, {timeout, <<"recv_timeout">>}};
        {error, etimedout} ->
            {error, {timeout, <<"recv_timeout">>}};
        {error, Reason} ->
            {error, {conn_failed, format_reason(Reason)}}
    catch
        Class:Reason ->
            {error, {conn_failed, format_reason({Class, Reason})}}
    end.

close(Sock) ->
    try ssl:close(Sock) catch _:_ -> ok end,
    nil.

monotonic_ms() ->
    erlang:monotonic_time(millisecond).

build_sni_and_ref_id(TlsServerNameBin, true, _IpTuple) ->
    case is_valid_host_bin(TlsServerNameBin) of
        false ->
            {error, <<"invalid_tls_server_name">>};
        true ->
            SniStr = binary_to_list(TlsServerNameBin),
            {ok, {server_name_indication, SniStr}, {dns_id, SniStr}}
    end;
build_sni_and_ref_id(_TlsServerNameBin, false, IpTuple) ->
    %% RFC 6066 section 3: IP address literals must not be sent as SNI hostnames.
    {ok, {server_name_indication, disable}, {ip, IpTuple}}.

classify_connect_error(timeout) ->
    {timeout, <<"connect_timeout">>};
classify_connect_error(etimedout) ->
    {timeout, <<"connect_timeout">>};
classify_connect_error({tls_alert, _} = Reason) ->
    {tls_failed, format_reason(Reason)};
classify_connect_error({bad_cert, _} = Reason) ->
    {tls_failed, format_reason(Reason)};
classify_connect_error({options, _} = Reason) ->
    {tls_failed, format_reason(Reason)};
classify_connect_error(esslconnect) ->
    {tls_failed, <<"esslconnect">>};
classify_connect_error({ssl, _} = Reason) ->
    {tls_failed, format_reason(Reason)};
classify_connect_error(econnrefused) ->
    {conn_failed, <<"econnrefused">>};
classify_connect_error(ehostunreach) ->
    {conn_failed, <<"ehostunreach">>};
classify_connect_error(enetunreach) ->
    {conn_failed, <<"enetunreach">>};
classify_connect_error(econnreset) ->
    {conn_failed, <<"econnreset">>};
classify_connect_error(closed) ->
    {conn_failed, <<"closed">>};
classify_connect_error(Reason) ->
    Msg = format_reason(Reason),
    case binary:match(Msg, [<<"tls">>, <<"ssl">>, <<"cert">>, <<"handshake">>, <<"hostname">>]) of
        nomatch -> {conn_failed, Msg};
        _ -> {tls_failed, Msg}
    end.

is_valid_host_bin(Bin) ->
    Size = byte_size(Bin),
    Size > 0 andalso Size =< 253 andalso is_non_ws_ascii(Bin).

is_non_ws_ascii(<<>>) ->
    true;
is_non_ws_ascii(<<B, Rest/binary>>) when B >= 16#21, B =< 16#7E ->
    is_non_ws_ascii(Rest);
is_non_ws_ascii(_) ->
    false.

ip_to_bin(IpTuple) ->
    list_to_binary(inet:ntoa(IpTuple)).

dedup([], Acc) ->
    lists:reverse(Acc);
dedup([H | T], Acc) ->
    case lists:member(H, Acc) of
        true -> dedup(T, Acc);
        false -> dedup(T, [H | Acc])
    end.

format_reason(Reason) ->
    iolist_to_binary(io_lib:format("~0p", [Reason])).
