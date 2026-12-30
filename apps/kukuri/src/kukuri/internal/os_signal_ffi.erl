-module(os_signal_ffi).

-behaviour(gen_event).

-export([
    install/1,
    uninstall/1,
    notify_signal_for_test/1,
    has_default_signal_handler/0,
    has_kukuri_signal_handler/0,
    get_plain_args/0,
    write_stderr/1,
    halt_with_code/1,
    default_node_id_raw/0,
    set_trap_exits/1,
    match_signal_msg/2,
    stop_supervisor/2
]).

-export([
    init/1,
    handle_event/2,
    handle_call/2,
    handle_info/2,
    terminate/2,
    code_change/3
]).

-spec install(pid()) -> {ok, reference()} | {error, binary()}.
install(TargetPid) when is_pid(TargetPid) ->
    try
        case has_kukuri_signal_handler() of
            true ->
                {error, <<"signal_handler_already_installed">>};
            false ->
                try
                    ok = os:set_signal(sigterm, handle),
                    ok = os:set_signal(sigint, handle)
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
    end.

-spec uninstall(reference()) -> nil.
uninstall(Ref) ->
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
    end.

-spec notify_signal_for_test(binary()) -> nil.
notify_signal_for_test(<<"sigterm">>) ->
    gen_event:notify(erl_signal_server, sigterm),
    nil;
notify_signal_for_test(<<"sigint">>) ->
    gen_event:notify(erl_signal_server, sigint),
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
                _ -> iolist_to_binary(Arg)
            end
        end,
        init:get_plain_arguments()
    ).

-spec write_stderr(binary()) -> nil.
write_stderr(Bin) when is_binary(Bin) ->
    io:put_chars(standard_error, [Bin, $\n]),
    nil.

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
    try
        gen_server:stop(Pid, shutdown, max(100, TimeoutMs))
    catch
        exit:noproc ->
            ok;
        exit:_ ->
            try erlang:exit(Pid, kill) catch _:_ -> ok end,
            ok
    after
        receive
            {'EXIT', Pid, _} -> ok
        after 50 -> ok
        end,
        erlang:process_flag(trap_exit, PrevTrap)
    end,
    nil.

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

init({{TargetPid, Ref}, _TermResult}) ->
    {ok, Prev} = erl_signal_handler:init([]),
    {ok, #{
        target => TargetPid,
        ref => Ref,
        had_default => true,
        prev => Prev
    }};
init({TargetPid, Ref}) ->
    {ok, #{
        target => TargetPid,
        ref => Ref,
        had_default => false,
        prev => #{}
    }}.

handle_event(sigterm, State = #{target := Pid, ref := Ref}) ->
    Pid ! {kukuri_os_signal, Ref, <<"sigterm">>},
    {ok, State};
handle_event(sigint, State = #{target := Pid, ref := Ref}) ->
    Pid ! {kukuri_os_signal, Ref, <<"sigint">>},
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

terminate(_Args, _State) ->
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

format_reason(Reason) ->
    iolist_to_binary(io_lib:format("~p", [Reason])).
