use concord_proto::ApiError;
use concord_proto::types::*;
use futures_util::StreamExt;
use tokio::sync::broadcast::error::RecvError;

use super::Control;
use crate::stream::{Delivery, Subscription};

impl Control {
    pub(super) async fn six_connect_quic(
        &self,
        params: SixConnectQuicParams,
    ) -> Result<Empty, ApiError> {
        if params.url.is_empty() || params.token.is_empty() {
            return Err(ApiError::invalid_field(
                "url",
                "url and token must not be empty",
            ));
        }
        self.engine
            .six_quic()
            .connect(params.url, params.token)
            .map_err(|msg| ApiError::invalid_field("url", msg))?;
        Ok(Empty {})
    }

    pub(super) async fn six_disconnect_quic(&self, _params: Empty) -> Result<Empty, ApiError> {
        self.engine.six_quic().disconnect();
        Ok(Empty {})
    }

    pub(super) async fn six_send_quic_event(
        &self,
        params: SixSendQuicEventParams,
    ) -> Result<Empty, ApiError> {
        self.engine.six_quic().send_event(params.payload);
        Ok(Empty {})
    }

    pub(super) async fn six_set_vpn_quic_state(
        &self,
        params: SixSetVpnStateParams,
    ) -> Result<Empty, ApiError> {
        self.engine.six_quic().set_vpn_active(params.active);
        Ok(Empty {})
    }

    pub(super) async fn six_quic_watch(
        &self,
        _params: SixQuicWatchParams,
    ) -> Result<Subscription<Empty, SixQuicEvent>, ApiError> {
        let rx = self.engine.six_quic().subscribe();
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            match rx.recv().await {
                Ok(payload) => Some((
                    Delivery::Event {
                        data: SixQuicEvent { payload },
                        dropped: 0,
                    },
                    rx,
                )),
                Err(RecvError::Lagged(_)) => Some((Delivery::Resync, rx)),
                Err(RecvError::Closed) => None,
            }
        })
        .boxed();
        Ok(Subscription::new(None, stream))
    }
}
