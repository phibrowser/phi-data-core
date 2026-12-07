use super::*;
use phi_core::sync::http;

impl Store<'_, '_> {
    /// Called only after consuming and checking the actual current attempt.
    /// A foreign callback must not move another account/round's clock or timer.
    pub(super) fn receive_sync_http(
        &mut self,
        response: &HttpResponse<'_>,
    ) -> Result<http::Observation, Error> {
        self.sync_session
            .scheduler
            .wake(response.received.monotonic_ms)
            .map_err(Error::SyncSchedule)?;
        let observation = http::inspect(
            response.headers,
            response.received,
            self.control.state()?.wall_offset,
        )
        .map_err(|_| Error::InvalidData)?;
        if matches!(response.status, 429 | 503) {
            // Even an absent/invalid/zero Retry-After cannot turn repeated hints
            // into a busy retry loop. A valid larger delay always wins.
            let delay = observation.retry_after_ms.unwrap_or(5000).max(5000);
            self.sync_session
                .scheduler
                .defer(response.received.monotonic_ms, delay)
                .map_err(Error::SyncSchedule)?;
        }
        Ok(observation)
    }
    pub(super) fn observe_sync_date(
        &mut self,
        response: &HttpResponse<'_>,
        observation: http::Observation,
        well_formed: bool,
    ) -> Result<(), Error> {
        if response.status == 200
            && well_formed
            && let Some(server) = observation.server_date_ms
        {
            self.control
                .set_measurement(server, response.received.wall_ms)?;
        }
        Ok(())
    }
}
