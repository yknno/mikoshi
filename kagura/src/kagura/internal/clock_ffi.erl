-module(clock_ffi).

-export([monotonic_ms/0,
         new_atomic_flag/0,
         set_atomic_flag/1,
         get_atomic_flag/1,
         parent_pid/0,
         unique_int/0,
         rescue_safe/1]).

monotonic_ms() ->
    erlang:monotonic_time(millisecond).

new_atomic_flag() ->
    atomics:new(1, [{signed, false}]).

set_atomic_flag(Ref) ->
    ok = atomics:put(Ref, 1, 1),
    nil.

get_atomic_flag(Ref) ->
    case atomics:get(Ref, 1) of
        0 -> false;
        _ -> true
    end.

parent_pid() ->
    case erlang:get('$ancestors') of
        [Pid | _] when is_pid(Pid) -> {ok, Pid};
        [Name | _] when is_atom(Name) ->
            case erlang:whereis(Name) of
                Pid when is_pid(Pid) -> {ok, Pid};
                _ -> {error, nil}
            end;
        _ -> {error, nil}
    end.

unique_int() ->
    erlang:unique_integer([monotonic, positive]).

%% Rescues any Erlang exception without ever returning exception messages,
%% thrown values, tuple payloads, or stack-frame call arguments.
rescue_safe(Thunk) ->
    try
        {ok, Thunk()}
    catch
        Class:Reason:Stacktrace ->
            {error, {
                class_bin(Class),
                kind_bin(Class, Reason),
                format_stack(Stacktrace)
            }}
    end.

class_bin(error) -> <<"error">>;
class_bin(exit) -> <<"exit">>;
class_bin(throw) -> <<"throw">>;
class_bin(_) -> <<"unknown">>.

kind_bin(throw, _Reason) ->
    <<"throw">>;
kind_bin(error, #{gleam_error := Tag}) ->
    case Tag of
        panic -> <<"gleam_panic">>;
        todo -> <<"gleam_todo">>;
        let_assert -> <<"gleam_let_assert">>;
        assert -> <<"gleam_assert">>;
        _ -> <<"gleam_error">>
    end;
kind_bin(error, Reason) ->
    safe_reason_tag(Reason);
kind_bin(exit, Reason) ->
    safe_reason_tag(Reason);
kind_bin(_, _) ->
    <<"unknown">>.

safe_reason_tag(Atom) when is_atom(Atom) ->
    whitelist_atom_bin(Atom);
safe_reason_tag(Tuple) when is_tuple(Tuple), tuple_size(Tuple) >= 1 ->
    Tag = element(1, Tuple),
    case is_atom(Tag) of
        true -> whitelist_atom_bin(Tag);
        false -> <<"unknown">>
    end;
safe_reason_tag(_) ->
    <<"unknown">>.

whitelist_atom_bin(badarg) -> <<"badarg">>;
whitelist_atom_bin(badarith) -> <<"badarith">>;
whitelist_atom_bin(badfun) -> <<"badfun">>;
whitelist_atom_bin(badarity) -> <<"badarity">>;
whitelist_atom_bin(undef) -> <<"undef">>;
whitelist_atom_bin(function_clause) -> <<"function_clause">>;
whitelist_atom_bin(if_clause) -> <<"if_clause">>;
whitelist_atom_bin(try_clause) -> <<"try_clause">>;
whitelist_atom_bin(badmatch) -> <<"badmatch">>;
whitelist_atom_bin(case_clause) -> <<"case_clause">>;
whitelist_atom_bin(badkey) -> <<"badkey">>;
whitelist_atom_bin(badmap) -> <<"badmap">>;
whitelist_atom_bin(badrecord) -> <<"badrecord">>;
whitelist_atom_bin(noproc) -> <<"noproc">>;
whitelist_atom_bin(normal) -> <<"normal">>;
whitelist_atom_bin(killed) -> <<"killed">>;
whitelist_atom_bin(shutdown) -> <<"shutdown">>;
whitelist_atom_bin(timeout) -> <<"timeout">>;
whitelist_atom_bin(timeout_value) -> <<"timeout_value">>;
whitelist_atom_bin(system_limit) -> <<"system_limit">>;
whitelist_atom_bin(enoent) -> <<"enoent">>;
whitelist_atom_bin(eacces) -> <<"eacces">>;
whitelist_atom_bin(econnrefused) -> <<"econnrefused">>;
whitelist_atom_bin(closed) -> <<"closed">>;
whitelist_atom_bin(_) -> <<"unknown">>.

format_stack(Stacktrace) when is_list(Stacktrace) ->
    [format_frame(Frame) || Frame <- lists:sublist(Stacktrace, 16)];
format_stack(_) ->
    [].

format_frame({Mod, Fun, ArityOrArgs, Loc}) when is_atom(Mod), is_atom(Fun), is_list(Loc) ->
    Arity = if
        is_list(ArityOrArgs) -> length(ArityOrArgs);
        is_integer(ArityOrArgs), ArityOrArgs >= 0 -> ArityOrArgs;
        true -> 0
    end,
    Base = iolist_to_binary([
        atom_to_binary(Mod, utf8),
        <<":">>,
        atom_to_binary(Fun, utf8),
        <<"/">>,
        integer_to_binary(Arity)
    ]),
    case {proplists:get_value(file, Loc), proplists:get_value(line, Loc)} of
        {File, Line} when File =/= undefined, is_integer(Line) ->
            case sanitize_basename(File) of
                <<>> -> iolist_to_binary([Base, <<" (line ">>, integer_to_binary(Line), <<")">>]);
                Name -> iolist_to_binary([Base, <<" (">>, Name, <<":">>, integer_to_binary(Line), <<")">>])
            end;
        {undefined, Line} when is_integer(Line) ->
            iolist_to_binary([Base, <<" (line ">>, integer_to_binary(Line), <<")">>]);
        _ ->
            Base
    end;
format_frame(_) ->
    <<"unknown:frame/0">>.

sanitize_basename(File) ->
    Raw = try
        iolist_to_binary(filename:basename(File))
    catch
        _:_ -> <<>>
    end,
    Clipped = case byte_size(Raw) > 128 of
        true -> binary:part(Raw, 0, 128);
        false -> Raw
    end,
    << <<(case B >= 16#20 andalso B =< 16#7e of true -> B; false -> $_ end)>>
       || <<B>> <= Clipped >>.

