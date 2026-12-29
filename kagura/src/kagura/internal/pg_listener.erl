-module(pg_listener).

-behaviour(gen_statem).

-export([start_link/9,
         stop/1,
         channel_name/0,
         ssl_config/2]).

-export([init/1,
         callback_mode/0,
         disconnected/3,
         connected/3,
         terminate/3]).

%% Channel used by both pg_notify sender and pg_listener receiver.
-define(CHANNEL, <<"kagura_wakeup">>).
-define(MIN_BACKOFF_MS, 100).
-define(MAX_BACKOFF_MS, 5000).

-record(data, {
    target_pid :: pid(),
    config :: map(),
    app_name :: {some, binary()} | none,
    conn :: tuple() | undefined,
    backoff_ms :: pos_integer(),
    connect_count :: non_neg_integer()
}).

channel_name() ->
    ?CHANNEL.

%% Starts a dedicated direct-connection LISTEN gen_statem.
%% SslMode is one of: ssl_disabled | ssl_verified.
%% IpVersion is one of: ipv4 | ipv6.
start_link(TargetPid, Host, Port, Database, User, PasswordOpt, SslMode, IpVersion, AppNameOpt) ->
    {SslEnabled, SslOptions} = ssl_config(Host, SslMode),
    SocketOptions = case IpVersion of
        ipv6 -> [inet6];
        _ -> []
    end,
    ConnParams = case AppNameOpt of
        {some, AppName} -> [{<<"application_name">>, AppName}];
        none -> []
    end,
    Config0 = #{
        host => binary_to_list(Host),
        port => Port,
        database => Database,
        user => User,
        ssl => SslEnabled,
        ssl_options => SslOptions,
        socket_options => SocketOptions,
        connection_parameters => ConnParams,
        trace => false,
        queue => false
    },
    Config = case PasswordOpt of
        {some, Pw} -> Config0#{password => Pw};
        none -> Config0
    end,
    case gen_statem:start_link(?MODULE, [TargetPid, Config, AppNameOpt], []) of
        {ok, Pid} -> {ok, Pid};
        {error, Reason} -> {error, iolist_to_binary(io_lib:format("~p", [Reason]))}
    end.

stop(Pid) when is_pid(Pid) ->
    try
        gen_statem:stop(Pid, normal, 5000)
    catch
        _:_ -> ok
    end,
    nil.

ssl_config(_Host, ssl_disabled) ->
    {false, []};
ssl_config(Host, ssl_verified) ->
    {true, [
        {verify, verify_peer},
        {cacerts, public_key:cacerts_get()},
        {server_name_indication, binary_to_list(Host)},
        {customize_hostname_check, [
            {match_fun, public_key:pkix_verify_hostname_match_fun(https)}
        ]}
    ]}.

init([TargetPid, Config, AppNameOpt]) ->
    erlang:process_flag(trap_exit, true),
    Data = #data{
        target_pid = TargetPid,
        config = Config,
        app_name = AppNameOpt,
        conn = undefined,
        backoff_ms = ?MIN_BACKOFF_MS,
        connect_count = 0
    },
    {ok, disconnected, Data, [{next_event, internal, connect}]}.

callback_mode() ->
    [state_functions].

disconnected(EventType, _Content, Data = #data{config = Config,
                                               app_name = AppNameOpt,
                                               target_pid = TargetPid,
                                               backoff_ms = BackoffMs,
                                               connect_count = Count})
  when EventType =:= internal; EventType =:= state_timeout ->
    case safe_open(Config) of
        {ok, Conn} ->
            case safe_setup_session(Conn, AppNameOpt) of
                ok ->
                    NewCount = Count + 1,
                    case NewCount >= 2 of
                        true -> TargetPid ! {kagura_pg_reconnected};
                        false -> ok
                    end,
                    {next_state, connected, Data#data{
                        conn = Conn,
                        backoff_ms = ?MIN_BACKOFF_MS,
                        connect_count = NewCount
                    }};
                error ->
                    safe_close(Conn),
                    NextBackoff = min(BackoffMs * 2, ?MAX_BACKOFF_MS),
                    {keep_state, Data#data{backoff_ms = NextBackoff},
                     [{state_timeout, BackoffMs, connect}]}
            end;
        {error, _Reason} ->
            NextBackoff = min(BackoffMs * 2, ?MAX_BACKOFF_MS),
            {keep_state, Data#data{backoff_ms = NextBackoff},
             [{state_timeout, BackoffMs, connect}]}
    end;
disconnected(EventType, Content, Data) ->
    handle_common(EventType, Content, Data).

connected(EventType, Content, Data) ->
    handle_common(EventType, Content, Data).

handle_common(cast, {set_parameter, _Name, _Value}, _Data) ->
    keep_state_and_data;
handle_common(info, {Tag, Socket, Binary}, Data = #data{conn = Conn, target_pid = TargetPid})
  when (Tag =:= tcp orelse Tag =:= ssl), Conn =/= undefined ->
    case conn_socket(Conn) of
        Socket ->
            %% Re-bind Conn1 so ParameterStatus updates or socket=closed never badmatch.
            case safe_process_active_data(Binary, Conn, TargetPid) of
                {ok, Conn1} ->
                    case conn_socket(Conn1) of
                        closed ->
                            close_and_reconnect(Data#data{conn = undefined});
                        Socket1 ->
                            SocketModule = conn_socket_module(Conn1),
                            case pgo_handler:setopts(SocketModule, Socket1, [{active, once}]) of
                                ok ->
                                    {keep_state, Data#data{conn = Conn1}};
                                _ ->
                                    close_and_reconnect(Data#data{conn = Conn1})
                            end
                    end;
                error ->
                    close_and_reconnect(Data)
            end;
        _OtherSocket ->
            keep_state_and_data
    end;
handle_common(info, {ClosedTag, Socket}, Data = #data{conn = Conn})
  when (ClosedTag =:= tcp_closed orelse ClosedTag =:= ssl_closed), Conn =/= undefined ->
    case conn_socket(Conn) of
        Socket -> close_and_reconnect(Data);
        _ -> keep_state_and_data
    end;
handle_common(info, {ErrorTag, Socket, _Reason}, Data = #data{conn = Conn})
  when (ErrorTag =:= tcp_error orelse ErrorTag =:= ssl_error), Conn =/= undefined ->
    case conn_socket(Conn) of
        Socket -> close_and_reconnect(Data);
        _ -> keep_state_and_data
    end;
handle_common(info, {'EXIT', PortOrPid, _Reason}, Data = #data{conn = Conn})
  when Conn =/= undefined ->
    case conn_socket(Conn) of
        PortOrPid -> close_and_reconnect(Data);
        _ -> keep_state_and_data
    end;
handle_common(_EventType, _Content, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, #data{conn = undefined}) ->
    ok;
terminate(_Reason, _State, #data{conn = Conn}) ->
    safe_close(Conn),
    ok.

close_and_reconnect(Data = #data{conn = Conn, backoff_ms = BackoffMs}) ->
    safe_close(Conn),
    NextBackoff = min(BackoffMs * 2, ?MAX_BACKOFF_MS),
    {next_state, disconnected, Data#data{conn = undefined, backoff_ms = NextBackoff},
     [{state_timeout, BackoffMs, connect}]}.

safe_open(Config) ->
    try pgo_handler:open(undefined, Config) of
        {ok, Conn} -> {ok, Conn};
        {error, Reason} -> {error, Reason}
    catch
        Class:Reason -> {error, {Class, Reason}}
    end.

safe_setup_session(Conn, AppNameOpt) ->
    AppOk = case AppNameOpt of
        none -> ok;
        {some, AppName} ->
            case binary:match(AppName, <<0>>) of
                nomatch ->
                    Escaped = binary:replace(AppName, <<"'">>, <<"''">>, [global]),
                    SetQuery = [<<"SET application_name = '">>, Escaped, <<"'">>],
                    try pgo_handler:extended_query(Conn, SetQuery, []) of
                        #{command := set} -> ok;
                        {error, _} -> error;
                        #{command := _} -> ok;
                        _ -> error
                    catch
                        _:_ -> error
                    end;
                _ ->
                    error
            end
    end,
    case AppOk of
        error -> error;
        ok ->
            Query = [<<"LISTEN ">>, ?CHANNEL],
            try pgo_handler:extended_query(Conn, Query, []) of
                #{command := listen} -> ok;
                _Other -> error
            catch
                _:_ -> error
            end
    end.

safe_process_active_data(Binary, Conn, TargetPid) ->
    try
        Conn1 = pgo_handler:process_active_data(
            Binary,
            Conn,
            fun({notification_response, _ProcId, Channel, Payload}) ->
                ChanBin = iolist_to_binary(Channel),
                case ChanBin of
                    ?CHANNEL ->
                        TargetPid ! {kagura_pg_notify, iolist_to_binary(Payload)};
                    _ ->
                        ok
                end;
               (_Other) ->
                ok
            end
        ),
        {ok, Conn1}
    catch
        _:_ -> error
    end.

safe_close(undefined) ->
    ok;
safe_close(Conn) ->
    case conn_socket(Conn) of
        closed -> ok;
        _Socket ->
            try
                pgo_handler:close(Conn)
            catch
                _:_ -> ok
            end,
            ok
    end.

%% pgo_internal.hrl #conn{} tuple layout (pgo 0.20.0):
%% {conn, owner, socket, socket_module, pool, parameters, ...}
conn_socket(Conn) ->
    element(3, Conn).

conn_socket_module(Conn) ->
    element(4, Conn).
