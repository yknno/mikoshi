-module(app_test_ffi).

-export([
    silence_logger_level/0,
    restore_logger_level/1,
    capture_logs/0,
    stop_capture_logs/0,
    capture_logs_with_default_formatter/0,
    stop_capture_logs_with_default_formatter/0,
    default_handler_formatter_module/0,
    log_listener_like_report/1,
    log_term_for_redaction_test/1,
    log/2
]).

silence_logger_level() ->
    #{level := Prev} = logger:get_primary_config(),
    ok = logger:set_primary_config(level, none),
    Prev.

restore_logger_level(Prev) ->
    ok = logger:set_primary_config(level, Prev),
    nil.

%% Redirects formatted log output to the caller's mailbox (default handler muted).
capture_logs() ->
    ok = logger:set_handler_config(default, level, none),
    ok = logger:add_handler(kukuri_log_capture, ?MODULE, #{
        config => #{target => self()},
        formatter => {logger_formatter, #{}}
    }),
    nil.

%% Stops capturing and returns every line captured so far.
stop_capture_logs() ->
    ok = logger:remove_handler(kukuri_log_capture),
    ok = logger:set_handler_config(default, level, all),
    drain_captured([]).

drain_captured(Acc) ->
    receive
        {captured_log, Bin} -> drain_captured([Bin | Acc])
    after 0 -> lists:reverse(Acc)
    end.

log(Event, #{config := #{target := Target}, formatter := {Mod, Cfg}}) ->
    Target ! {captured_log, unicode:characters_to_binary(Mod:format(Event, Cfg))},
    ok.

%% Redirects formatted log output to the caller's mailbox using whatever
%% formatter is currently installed on the `default` handler (default muted).
capture_logs_with_default_formatter() ->
    {ok, HandlerCfg} = logger:get_handler_config(default),
    Formatter = maps:get(formatter, HandlerCfg, {logger_formatter, #{}}),
    PrevLevel = maps:get(level, HandlerCfg, all),
    ok = logger:set_handler_config(default, level, none),
    ok = logger:add_handler(kukuri_log_capture_default, ?MODULE, #{
        config => #{target => self()},
        level => PrevLevel,
        formatter => Formatter
    }),
    PrevLevel.

stop_capture_logs_with_default_formatter() ->
    {ok, HandlerCfg} = logger:get_handler_config(kukuri_log_capture_default),
    PrevLevel = maps:get(level, HandlerCfg, all),
    ok = logger:remove_handler(kukuri_log_capture_default),
    ok = logger:set_handler_config(default, level, PrevLevel),
    drain_captured([]).

default_handler_formatter_module() ->
    case logger:get_handler_config(default) of
        {ok, #{formatter := {Mod, _}}} -> atom_to_binary(Mod, utf8);
        _ -> <<"none">>
    end.

%% Same shape as a `pg_listener` state dump: config map nested in a record,
%% next to an improper list that a naive traversal would crash on.
log_listener_like_report(Password) ->
    Data = {data, self(), #{host => "h", password => Password}, none},
    logger:error("state ~p", [{connected, Data}]),
    logger:error(#{state => Data, opts => [{password, Password}], tail => [a | b]}),
    nil.

log_term_for_redaction_test(Term) ->
    logger:error("term ~p", [Term]),
    logger:error(#{term => Term}),
    nil.
