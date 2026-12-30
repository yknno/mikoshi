-module(app_test_ffi).

-export([silence_logger_level/0, restore_logger_level/1]).

silence_logger_level() ->
    #{level := Prev} = logger:get_primary_config(),
    ok = logger:set_primary_config(level, none),
    Prev.

restore_logger_level(Prev) ->
    ok = logger:set_primary_config(level, Prev),
    nil.
