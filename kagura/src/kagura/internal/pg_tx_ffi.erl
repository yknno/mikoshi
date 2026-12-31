-module(pg_tx_ffi).

-export([with_checked_out/3]).

%% Checks out a pooled connection with an explicit `pgo_pool` holder deadline
%% timeout (ms) instead of `pgo_pool`'s hardcoded 5000ms default, runs `Fun`
%% with `{single_connection, RawConn}`, and always checks the connection back in.
with_checked_out({pool, Name}, TimeoutMs, Fun)
  when is_atom(Name), is_integer(TimeoutMs), TimeoutMs > 0 ->
    case pgo:checkout(Name, [{timeout, TimeoutMs}]) of
        {ok, Ref, RawConn} ->
            try
                {ok, Fun({single_connection, RawConn})}
            after
                pgo:checkin(Ref, RawConn)
            end;
        {error, closed} ->
            {error, query_timeout};
        {error, _} ->
            {error, connection_unavailable}
    end;
with_checked_out({single_connection, _} = SingleConn, _TimeoutMs, Fun) ->
    {ok, Fun(SingleConn)}.
