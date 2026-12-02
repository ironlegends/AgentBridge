//! Durable, opt-in actor credentials. The transport verifies signatures and owns
//! encryption. This layer atomically pairs enrollment with a Core actor.
use rusqlite::{params, Connection, OptionalExtension};

use crate::store::{denied, insert_context, require_id, write, Result};

const TABLE: &str = "
CREATE TABLE IF NOT EXISTS mission_signed_actors_v1 (
    context_id TEXT PRIMARY KEY NOT NULL REFERENCES agent_contexts(context_id),
    audience TEXT NOT NULL,
    verification_key BLOB NOT NULL CHECK (length(verification_key) = 32),
    recovery_key BLOB NOT NULL CHECK (length(recovery_key) = 32),
    sealed_handle BLOB NOT NULL,
    next_sequence INTEGER NOT NULL DEFAULT 0 CHECK (next_sequence >= 0),
    UNIQUE (audience, recovery_key)
) STRICT;";

pub struct Credential {
    pub verification_key: [u8; 32],
    pub recovery_key: [u8; 32],
    pub sealed_handle: Vec<u8>,
    pub next_sequence: i64,
}

pub fn initialize(conn: &mut Connection) -> Result<()> {
    write(conn, |tx| Ok(tx.execute_batch(TABLE)?))
}

pub fn enroll(
    conn: &mut Connection,
    audience: &str,
    verification: &[u8; 32],
    recovery: &[u8; 32],
    seal: impl FnOnce(&str, &str) -> Result<Vec<u8>>,
) -> Result<String> {
    if verification == recovery {
        return Err(denied("Use a separate key for mission recovery."));
    }
    write(conn, |tx| {
        let existing: Option<(String, Vec<u8>)> = tx.query_row(
            "SELECT context_id,verification_key FROM mission_signed_actors_v1 WHERE audience=?1 AND recovery_key=?2",
            params![audience,recovery], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        if let Some((id, current)) = existing {
            if current != verification {
                return Err(denied("The recovery key is already enrolled."));
            }
            return Ok(id);
        }
        let created = insert_context(tx)?;
        let encrypted = seal(&created.context_id, &created.context_handle)?;
        tx.execute(
            "INSERT INTO mission_signed_actors_v1(context_id,audience,verification_key,recovery_key,sealed_handle) VALUES(?1,?2,?3,?4,?5)",
            params![created.context_id,audience,verification,recovery,encrypted],
        )?;
        Ok(created.context_id)
    })
}

pub fn credential(conn: &Connection, id: &str, audience: &str) -> Result<Credential> {
    require_id("ctx", id)?;
    conn.query_row(
        "SELECT verification_key,recovery_key,sealed_handle,next_sequence FROM mission_signed_actors_v1 WHERE context_id=?1 AND audience=?2",
        params![id,audience],
        |row| Ok(Credential {
            verification_key: row.get(0)?,
            recovery_key: row.get(1)?,
            sealed_handle: row.get(2)?,
            next_sequence: row.get(3)?,
        }),
    ).optional()?.ok_or_else(|| denied("Unknown signed actor for this authorization."))
}

/// Consume before business dispatch, including requests the mission later refuses.
/// Compare-and-swap also serializes independent server instances on the same DB.
pub fn consume(
    conn: &mut Connection,
    id: &str,
    audience: &str,
    sequence: i64,
    replacement: Option<&[u8; 32]>,
) -> Result<i64> {
    let next = sequence
        .checked_add(1)
        .ok_or_else(|| denied("Actor sequence exhausted."))?;
    write(conn, |tx| {
        let changed = tx.execute(
            "UPDATE mission_signed_actors_v1
             SET next_sequence=?4,verification_key=coalesce(?5,verification_key)
             WHERE context_id=?1 AND audience=?2 AND next_sequence=?3",
            params![id, audience, sequence, next, replacement],
        )?;
        if changed != 1 {
            return Err(denied("Actor sequence was already consumed."));
        }
        Ok(next)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn enrollment_is_atomic_and_one_credential_update_wins_across_connections() {
        let temp = std::env::temp_dir();
        #[cfg(unix)]
        let temp = temp.canonicalize().expect("physical temporary directory");
        let root = temp.join(format!(
            "mission-actors-{}",
            crate::operator::random_token_hex(16)
        ));
        std::fs::create_dir(&root).unwrap();
        struct Clean(std::path::PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _clean = Clean(root.clone());
        let path = root.join("core.sqlite");
        let mut db = agent_bridge_core::CoreDatabase::initialize_new(&path).unwrap();
        initialize(db.connection_mut()).unwrap();
        let failed = enroll(db.connection_mut(), "grant", &[3; 32], &[5; 32], |_, _| {
            Err(denied("seal failed"))
        });
        assert!(failed.is_err());
        let context_count: i64 = db
            .connection()
            .query_row("SELECT count(*) FROM agent_contexts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(context_count, 0);
        let id = enroll(db.connection_mut(), "grant", &[3; 32], &[5; 32], |_, _| {
            Ok(vec![1, 2, 3])
        })
        .unwrap();
        let start = Arc::new(Barrier::new(2));
        let wins = std::thread::scope(|scope| {
            let handles: Vec<_> = [6, 7]
                .into_iter()
                .map(|replacement| {
                    let start = &start;
                    let path = &path;
                    let id = &id;
                    scope.spawn(move || {
                        // Exercise the storage CAS independently of the
                        // production transport's offline-open policy.
                        let mut conn = Connection::open(path).unwrap();
                        conn.busy_timeout(std::time::Duration::from_secs(3))
                            .unwrap();
                        start.wait();
                        consume(&mut conn, id, "grant", 0, Some(&[replacement; 32]))
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().unwrap().ok())
                .collect::<Vec<_>>()
        });
        assert_eq!(wins, vec![1]);
        let result = credential(db.connection(), &id, "grant").unwrap();
        assert_eq!(result.next_sequence, 1);
        assert!(result.verification_key == [6; 32] || result.verification_key == [7; 32]);
    }
}
