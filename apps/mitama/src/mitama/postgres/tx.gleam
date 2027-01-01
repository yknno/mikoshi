import gleam/erlang/process
import mitama/port.{
  type ReadTxContext, type StoreError, type TxAbort, type TxError, type TxRunner,
  type WriteTxContext, AbortTransaction, AbortedByCallback, ReadTxContext,
  Retryable, TransactionStoreError, TxRunner, WriteTxContext,
}
import mitama_account/account.{
  type PendingAccountDeactivation, type SubjectRevocationReceipt,
}
import pog

const default_max_retries = 3

const retry_backoff_step_ms = 5

/// Builds a standalone `TxRunner` for `apps/mitama` unit/PG tests and standalone
/// operation. In single-BEAM production (`apps/mikoshi`), inject a `TxRunner`
/// backed by `kukuri/postgres/store.run_composed_write_tx` so `revoke_subject`
/// runs `withdraw_subject_with_repos` on the exact same PG transaction.
pub fn new_standalone_runner(
  conn: pog.Connection,
  on_revoke: fn(pog.Connection, PendingAccountDeactivation) ->
    Result(SubjectRevocationReceipt, StoreError),
) -> TxRunner {
  TxRunner(
    run_write: fn(cb) {
      run_write_with_retry(conn, on_revoke, cb, 1, default_max_retries)
    },
    run_read: fn(cb) { run_read_tx(conn, cb) },
  )
}

fn run_write_with_retry(
  conn: pog.Connection,
  on_revoke: fn(pog.Connection, PendingAccountDeactivation) ->
    Result(SubjectRevocationReceipt, StoreError),
  cb: fn(WriteTxContext) -> Result(Nil, TxAbort),
  attempt: Int,
  retries_left: Int,
) -> Result(Nil, TxError) {
  let transient_box = process.new_subject()
  let classify = fn(qerr) {
    let err = port.classify_pg_error(qerr)
    case err {
      Retryable(_) -> process.send(transient_box, err)
      _ -> Nil
    }
    err
  }
  let tx_res =
    pog.transaction(conn, fn(tx_conn) {
      let ctx =
        WriteTxContext(
          conn: tx_conn,
          revoke_subject: fn(pending) { on_revoke(tx_conn, pending) },
          classify_error: classify,
        )
      cb(ctx)
    })
  let last_retryable = drain_retryable(transient_box, Error(Nil))
  case tx_res, last_retryable {
    Ok(Nil), _ -> Ok(Nil)
    Error(pog.TransactionRolledBack(AbortTransaction)), Ok(err) ->
      case retries_left > 0 {
        True -> {
          process.sleep(attempt * retry_backoff_step_ms)
          run_write_with_retry(
            conn,
            on_revoke,
            cb,
            attempt + 1,
            retries_left - 1,
          )
        }
        False -> Error(TransactionStoreError(err))
      }
    Error(pog.TransactionRolledBack(AbortTransaction)), Error(Nil) ->
      Error(AbortedByCallback)
    Error(pog.TransactionQueryError(qerr)), _ -> {
      let store_err = port.classify_pg_error(qerr)
      case store_err, retries_left > 0 {
        Retryable(_), True -> {
          process.sleep(attempt * retry_backoff_step_ms)
          run_write_with_retry(
            conn,
            on_revoke,
            cb,
            attempt + 1,
            retries_left - 1,
          )
        }
        _, _ -> Error(TransactionStoreError(store_err))
      }
    }
  }
}

fn drain_retryable(
  box: process.Subject(StoreError),
  last: Result(StoreError, Nil),
) -> Result(StoreError, Nil) {
  case process.receive(box, within: 0) {
    Ok(err) -> drain_retryable(box, Ok(err))
    Error(Nil) -> last
  }
}

fn run_read_tx(
  conn: pog.Connection,
  cb: fn(ReadTxContext) -> Result(Nil, TxAbort),
) -> Result(Nil, TxError) {
  let tx_res =
    pog.transaction(conn, fn(tx_conn) {
      case
        pog.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        |> pog.execute(tx_conn)
      {
        Error(qerr) -> {
          let _ = qerr
          Error(AbortTransaction)
        }
        Ok(_) -> {
          let ctx =
            ReadTxContext(conn: tx_conn, classify_error: port.classify_pg_error)
          cb(ctx)
        }
      }
    })
  case tx_res {
    Ok(Nil) -> Ok(Nil)
    Error(pog.TransactionRolledBack(AbortTransaction)) ->
      Error(AbortedByCallback)
    Error(pog.TransactionQueryError(qerr)) ->
      Error(TransactionStoreError(port.classify_pg_error(qerr)))
  }
}

/// Convenience helper for standalone tests returning a synthetic receipt without `kukuri`.
pub fn test_noop_revoker(
  _conn: pog.Connection,
  pending: PendingAccountDeactivation,
) -> Result(SubjectRevocationReceipt, StoreError) {
  Ok(account.acknowledge_subject_revocation(pending))
}
