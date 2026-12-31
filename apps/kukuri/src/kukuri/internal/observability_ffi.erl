-module(observability_ffi).

-export([new_counters/1, add_counter/3, get_counter/2, monotonic_ms/0, unix_ms/0]).

new_counters(Size) ->
    counters:new(Size, [write_concurrency]).

add_counter(Ref, Idx, Delta) ->
    ok = counters:add(Ref, Idx, Delta),
    nil.

get_counter(Ref, Idx) ->
    counters:get(Ref, Idx).

monotonic_ms() ->
    erlang:monotonic_time(millisecond).

unix_ms() ->
    erlang:system_time(millisecond).
