use std::sync::Arc;

use concord_common::CoreOptions;
use concord_config::Profile;
use concord_group::SelectionStore;
use concord_platform::HomeDir;

use super::{Engine, peer_ports};
use crate::apply::{self, Applied};
use crate::error::Failure;

/// What an apply installs: the profile its request asked for, or the built-in default in place
/// of one it rejected.
pub(super) struct Candidate {
    pub(super) built: apply::Built,
    pub(super) limits: concord_mitm::Limits,
    pub(super) save: Option<Vec<u8>>,
    pub(super) managed: bool,
    pub(super) rejected: Option<Failure>,
}

impl Engine {
    /// Reads and builds the request's profile in `home`. A core that owns its profile keeps the config it runs over a rejected one, as
    /// mihomo does; a host, or a core running nothing, gets the built-in default.
    pub(super) async fn candidate(
        &self,
        home: &Arc<HomeDir>,
        source: apply::Source,
        ports: &peer_ports::Source<'_>,
        selections: &Arc<SelectionStore>,
        options: &CoreOptions,
        previous: Option<&Applied>,
    ) -> Result<Candidate, Failure> {
        let keep_running = matches!(ports, peer_ports::Source::Profile) && previous.is_some();
        let loaded = match apply::read_profile(&self.shared, home, source).await? {
            Ok((profile, save, managed)) => Ok((
                self.mitm.resolve_limits(&profile.mitm)?,
                profile,
                save,
                managed,
            )),
            Err(err) => Err(err),
        };
        self.ensure_bootstrap(home).await?;
        let build =
            |profile| apply::build(&self.shared, previous, home, profile, selections, options);
        let loaded = loaded.and_then(|(limits, profile, save, managed)| {
            let peers = (ports.ports(&profile)?, ports.ignored(&profile));
            Ok((limits, profile, save, managed, peers))
        });
        let err = match loaded {
            Ok((limits, profile, save, managed, (peer_ports, ignored))) => {
                match build(profile).await {
                    Ok(mut built) => {
                        built.applied.peer_ports = peer_ports;
                        built.warnings.settled.extend(ignored);
                        return Ok(Candidate {
                            built,
                            limits,
                            save,
                            managed,
                            rejected: None,
                        });
                    }
                    Err(err) => err,
                }
            }
            Err(err) => err,
        };
        if keep_running {
            return Err(Failure::config_kept(err));
        }
        tracing::error!(
            "config apply failed, falling back to the built-in default - no proxies will be available: {err}"
        );
        let Ok(mut built) = build(Profile::rejected_empty()).await else {
            return Err(Failure::config_rejected(err));
        };
        built.applied.fell_back = true;
        built.restore_selections = false;
        Ok(Candidate {
            built,
            limits: concord_mitm::Limits::defaults(),
            save: None,
            managed: false,
            rejected: Some(Failure::config_rejected(err)),
        })
    }
}
