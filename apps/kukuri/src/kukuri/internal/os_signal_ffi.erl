-module(os_signal_ffi).

-behaviour(gen_event).

-export([
    install/1,
    uninstall/1,
    notify_signal_for_test/1,
    has_default_signal_handler/0,
    has_kukuri_signal_handler/0,
    get_plain_args/0,
    halt_with_code/1,
    default_node_id_raw/0,
    set_trap_exits/1,
    match_signal_msg/2,
    stop_supervisor/2,
    kill_and_wait/2,
    drain_exit/1,
    new_once_flag/0,
    claim_once/1,
    is_process_alive/1
]).

-export([
    init/1,
    handle_event/2,
    handle_call/2,
    handle_info/2,
    terminate/2,
    code_change/3
]).

-define(LOCK_TABLE, kukuri_signal_lock_ets).
-define(LOCK_MAX_RETRIES, 1000).

-spec install(pid()) -> {ok, reference()} | {error, binary()}.
install(TargetPid) when is_pid(TargetPid) ->
    with_signal_lock(fun() ->
        try
            case has_kukuri_signal_handler() of
                true ->
                    {error, <<"signal_handler_already_installed">>};
                false ->
                    try
                        ok = os:set_signal(sigterm, handle)
                    catch
                        _:_ -> ok
                    end,
                    Ref = make_ref(),
                    Res =
                        case has_default_signal_handler() of
                            true ->
                                gen_event:swap_handler(
                                    erl_signal_server,
                                    {erl_signal_handler, swap},
                                    {?MODULE, {TargetPid, Ref}}
                                );
                            false ->
                                gen_event:add_handler(
                                    erl_signal_server,
                                    ?MODULE,
                                    {TargetPid, Ref}
                                )
                        end,
                    case Res of
                        ok ->
                            {ok, Ref};
                        {error, Reason} ->
                            {error, format_reason(Reason)};
                        {'EXIT', Reason} ->
                            {error, format_reason(Reason)}
                    end
            end
        catch
            _:CatchReason ->
                {error, format_reason(CatchReason)}
        end
    end).

-spec uninstall(reference()) -> nil.
uninstall(Ref) ->
    Res = with_signal_lock(fun() ->
        try
            case has_kukuri_signal_handler() of
                false ->
                    nil;
                true ->
                    case gen_event:call(erl_signal_server, ?MODULE, {check_ref, Ref}) of
                        {true, true} ->
                            _ = gen_event:swap_handler(
                                erl_signal_server,
                                {?MODULE, swap},
                                {erl_signal_handler, []}
                            ),
                            nil;
                        {true, false} ->
                            _ = gen_event:delete_handler(erl_signal_server, ?MODULE, stop),
                            nil;
                        _ ->
                            nil
                    end
            end
        catch
            _:_ -> nil
        end
    end),
    drain_signal_ref(Ref),
    case Res of
        nil -> nil;
        _ -> nil
    end.

drain_signal_ref(Ref) ->
    receive
        {kukuri_os_signal, Ref, _} -> drain_signal_ref(Ref)
    after 0 -> ok
    end.

with_signal_lock(Fun) ->
    with_signal_lock(Fun, ?LOCK_MAX_RETRIES).

with_signal_lock(_Fun, 0) ->
    {error, <<"signal_lock_timeout">>};
with_signal_lock(Fun, Retries) ->
    LockTab =
        try ets:new(?LOCK_TABLE, [named_table, public]) of
            T -> {ok, T}
        catch
            error:badarg -> busy
        end,
    case LockTab of
        {ok, Tab} ->
            try
                Fun()
            after
                try ets:delete(Tab) catch _:_ -> ok end
            end;
        busy ->
            timer:sleep(5),
            with_signal_lock(Fun, Retries - 1)
    end.

-spec notify_signal_for_test(binary()) -> nil.
notify_signal_for_test(<<"sigterm">>) ->
    gen_event:notify(erl_signal_server, sigterm),
    nil;
notify_signal_for_test(_) ->
    nil.

-spec has_default_signal_handler() -> boolean().
has_default_signal_handler() ->
    try
        lists:member(erl_signal_handler, gen_event:which_handlers(erl_signal_server))
    catch
        _:_ -> false
    end.

-spec has_kukuri_signal_handler() -> boolean().
has_kukuri_signal_handler() ->
    try
        lists:member(?MODULE, gen_event:which_handlers(erl_signal_server))
    catch
        _:_ -> false
    end.

-spec get_plain_args() -> [binary()].
get_plain_args() ->
    lists:map(
        fun(Arg) ->
            case unicode:characters_to_binary(Arg) of
                Bin when is_binary(Bin) -> Bin;
                _ -> <<>>
            end
        end,
        init:get_plain_arguments()
    ).

-spec halt_with_code(integer()) -> no_return().
halt_with_code(Code) when is_integer(Code) ->
    erlang:halt(Code, [{flush, true}]).

-spec default_node_id_raw() -> binary().
default_node_id_raw() ->
    Host =
        case inet:gethostname() of
            {ok, H} -> H;
            _ -> "node"
        end,
    PidStr = os:getpid(),
    SanitizedHost = sanitize_node_segment(Host),
    Suffix = "-" ++ sanitize_node_segment(PidStr),
    Prefix = "kukuri-",
    MaxHostLen = max(1, 64 - length(Prefix) - length(Suffix)),
    TruncHost =
        case SanitizedHost of
            "" -> "node";
            _ -> lists:sublist(SanitizedHost, MaxHostLen)
        end,
    Raw = Prefix ++ TruncHost ++ Suffix,
    list_to_binary(lists:sublist(Raw, 64)).

-spec set_trap_exits(boolean()) -> boolean().
set_trap_exits(Enabled) when is_boolean(Enabled) ->
    erlang:process_flag(trap_exit, Enabled).

-spec match_signal_msg(term(), reference()) -> {ok, binary()} | {error, nil}.
match_signal_msg({kukuri_os_signal, MsgRef, SigBin}, ExpectedRef)
    when is_reference(MsgRef), MsgRef =:= ExpectedRef, is_binary(SigBin)
->
    {ok, SigBin};
match_signal_msg(_, _) ->
    {error, nil}.

-spec stop_supervisor(pid(), pos_integer()) -> nil.
stop_supervisor(Pid, TimeoutMs) when is_pid(Pid), is_integer(TimeoutMs) ->
    PrevTrap = erlang:process_flag(trap_exit, true),
    MonRef = erlang:monitor(process, Pid),
    try
        try
            gen_server:stop(Pid, shutdown, max(100, TimeoutMs))
        catch
            exit:noproc ->
                receive
                    {'DOWN', MonRef, process, Pid, _} -> ok
                after 100 -> ok
                end;
            exit:_ ->
                try erlang:exit(Pid, kill) catch _:_ -> ok end,
                receive
                    {'DOWN', MonRef, process, Pid, _} -> ok
                after 2000 -> ok
                end
        end
    after
        try erlang:unlink(Pid) catch _:_ -> ok end,
        erlang:demonitor(MonRef, [flush]),
        drain_exit_raw(Pid),
        erlang:process_flag(trap_exit, PrevTrap)
    end,
    nil.

-spec kill_and_wait(pid(), pos_integer()) -> nil.
kill_and_wait(Pid, TimeoutMs) when is_pid(Pid), is_integer(TimeoutMs) ->
    PrevTrap = erlang:process_flag(trap_exit, true),
    MonRef = erlang:monitor(process, Pid),
    try
        case erlang:is_process_alive(Pid) of
            false ->
                receive
                    {'DOWN', MonRef, process, Pid, _} -> ok
                after 100 -> ok
                end;
            true ->
                try erlang:exit(Pid, kill) catch _:_ -> ok end,
                receive
                    {'DOWN', MonRef, process, Pid, _} -> ok
                after max(100, TimeoutMs) -> ok
                end
        end
    after
        try erlang:unlink(Pid) catch _:_ -> ok end,
        erlang:demonitor(MonRef, [flush]),
        drain_exit_raw(Pid),
        erlang:process_flag(trap_exit, PrevTrap)
    end,
    nil.

-spec drain_exit(pid()) -> nil.
drain_exit(Pid) when is_pid(Pid) ->
    drain_exit_raw(Pid),
    nil.

drain_exit_raw(Pid) ->
    receive
        {'EXIT', Pid, _} -> drain_exit_raw(Pid)
    after 0 -> ok
    end.

-spec new_once_flag() -> atomics:atomics_ref().
new_once_flag() ->
    atomics:new(1, []).

-spec claim_once(atomics:atomics_ref()) -> boolean().
claim_once(Ref) ->
    atomics:compare_exchange(Ref, 1, 0, 1) =:= ok.

-spec is_process_alive(pid()) -> boolean().
is_process_alive(Pid) when is_pid(Pid) ->
    erlang:is_process_alive(Pid).

sanitize_node_segment(Str) ->
    lists:filter(
        fun(Ch) ->
            (Ch >= $a andalso Ch =< $z) orelse
                (Ch >= $A andalso Ch =< $Z) orelse
                (Ch >= $0 andalso Ch =< $9) orelse
                Ch =:= $. orelse Ch =:= $_ orelse Ch =:= $-
        end,
        Str
    ).

%% gen_event callbacks

watch_target(TargetPid, Ref) ->
    MonRef = erlang:monitor(process, TargetPid),
    receive
        {'DOWN', MonRef, process, TargetPid, _} ->
            _ = uninstall(Ref),
            ok;
        {stop_watch, Ref} ->
            erlang:demonitor(MonRef, [flush]),
            ok
    end.

init({{TargetPid, Ref}, TermResult}) ->
    HadDefault = (TermResult =:= ok),
    Prev =
        case HadDefault of
            true ->
                {ok, P} = erl_signal_handler:init([]),
                P;
            false ->
                #{}
        end,
    WatcherPid = spawn(fun() -> watch_target(TargetPid, Ref) end),
    {ok, #{
        target => TargetPid,
        watcher => WatcherPid,
        ref => Ref,
        had_default => HadDefault,
        prev => Prev
    }};
init({TargetPid, Ref}) ->
    WatcherPid = spawn(fun() -> watch_target(TargetPid, Ref) end),
    {ok, #{
        target => TargetPid,
        watcher => WatcherPid,
        ref => Ref,
        had_default => false,
        prev => #{}
    }}.

handle_event(sigterm, State = #{target := Pid, ref := Ref}) ->
    Pid ! {kukuri_os_signal, Ref, <<"sigterm">>},
    {ok, State};
handle_event(Other, State = #{had_default := true, prev := Prev}) ->
    try erl_signal_handler:handle_event(Other, Prev) of
        {ok, NextPrev} -> {ok, State#{prev => NextPrev}};
        _ -> {ok, State}
    catch
        _:_ -> {ok, State}
    end;
handle_event(_Other, State) ->
    {ok, State}.

handle_call({check_ref, Ref}, State = #{ref := MyRef, had_default := HadDefault}) ->
    {ok, {MyRef =:= Ref, HadDefault}, State};
handle_call(_Request, State) ->
    {ok, ok, State}.

handle_info(_Info, State) ->
    {ok, State}.

terminate(_Args, #{watcher := WatcherPid, ref := Ref}) ->
    try WatcherPid ! {stop_watch, Ref} catch _:_ -> ok end,
    ok;
terminate(_Args, _State) ->
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

format_reason(Reason) ->
    iolist_to_binary(io_lib:format("~p", [Reason])).
