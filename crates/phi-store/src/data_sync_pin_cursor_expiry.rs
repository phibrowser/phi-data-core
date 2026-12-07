//! Bounded completion-time sweep; Pin history and removal share one transaction.
use super::*;
use phi_core::{pin_identity::Key, projection, sync::owned_retention::tombstone_expired};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub examined: usize,
    pub expired: usize,
    pub deferred: usize,
    pub more: bool,
    after: Option<Vec<u8>>,
}
impl Store<'_, '_> {
    pub fn sweep_sync_pin_cursor_retention(
        &mut self,
        token: MountToken,
        handle: &Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        self.round_step(|store| store.sweep_sync_pin_cursor_retention_step(token, handle, wall_ms))
    }
    fn sweep_sync_pin_cursor_retention_step(
        &mut self,
        token: MountToken,
        handle: &Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(handle)?;
        publish::gate(&self.db, &active)?;
        if wall_ms < 0 {
            return Err(Error::InvalidData);
        }
        if active.recovery_only {
            return Err(Error::RecoveryRequired);
        }
        if active.pin_cursor_retention_done {
            self.sync_session.active = Some(active);
            return Ok(Progress::default());
        }
        let ids=self.db.prepare("SELECT identity FROM entity_cursors WHERE kind=4 AND deleted_at_ms IS NOT NULL AND identity>? ORDER BY identity LIMIT 26")?.query_map([active.pin_cursor_retention_after.as_deref().unwrap_or(&[])],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
        let mut p = Progress {
            more: ids.len() > 25,
            ..Default::default()
        };
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(|db|{
            let gates=repairs::load(db,header(db)?.0)?;
            let scope_ready=pins::publication::current(db,active.pin_scope)? && active.pin_scope.is_some_and(|c|c.stable());
            // Review R-g4-5: a cursor a stored kind-32 v4 form-(b) proof binds is
            // never expired while that record exists.
            let bound=pins::form_b_bindings(db)?;
            for (i,identity) in ids.iter().take(25).enumerate(){
                p.examined+=1;p.after=Some(identity.clone());
                let key=Key::decode(identity).map_err(|_|Error::InvalidData)?;
                let deleted:Option<i64>=db.query_row("SELECT deleted_at_ms FROM entity_cursors WHERE kind=4 AND identity=?",[identity],|r|r.get(0))?;
                if !tombstone_expired(deleted,wall_ms).map_err(|_|Error::InvalidData)? {continue}
                let entity=phi_core::sync::prepared::EntityKey{kind:projection::Kind::Pin,identity:identity.clone()};
                let retained:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON b.batch_uuid=c.batch_uuid WHERE b.status IN(0,1,3) AND c.kind=4 AND c.identity=?)",[identity],|r|r.get(0))?;
                let association:(Option<String>,i64)=db.query_row("SELECT server_id,server_version FROM entity_cursors WHERE kind=4 AND identity=?",[identity],|r|Ok((r.get(0)?,r.get(1)?)))?;
                let tag=entity.tag().map_err(|_|Error::InvalidData)?;
                let pinned=association.0.is_some_and(|server|bound.contains(&(tag,server,association.1)));
                if retained || pinned || arrivals::held_for_key(db,&entity)? || gates.footprint(&[],std::slice::from_ref(&key)).is_some()
                    || !scope_ready || !pins::expiry::record(db,&key,wall_ms)? {p.deferred+=1;continue}
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncPinCursorRetention(i*2))?;
                db.execute("DELETE FROM live_rejections WHERE kind=4 AND identity=?",[identity])?;
                db.execute("DELETE FROM entity_cursors WHERE kind=4 AND identity=?",[identity])?;
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncPinCursorRetention(i*2+1))?;
                #[cfg(not(test))] let _=i;
                p.expired+=1;
            }
            Ok(())
        },|db|validate(db).map(|_|()))?;
        active.pin_cursor_retention_after = p.after.clone();
        active.pin_cursor_retention_done = !p.more;
        self.sync_session.active = Some(active);
        Ok(p)
    }
}
