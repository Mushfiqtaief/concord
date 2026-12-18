use std::sync::Arc;

use age::secrecy::ExposeSecret;
use age::x25519;
use concord_api::{Control, ControlOptions, ControlService, EventBus};
use concord_engine::{Engine, EngineConfig};
use concord_platform::NativePlatform;
use concord_proto::types::*;
use concord_proto::{ApiError, ErrorData};
use serde_json::json;

fn assert_restricted(err: ApiError, label: &str) {
    match err.data {
        ErrorData::Rejected {
            reason: Some(reason),
            ..
        } => {
            assert_eq!(reason, "restricted", "{label}: unexpected reason {reason}");
        }
        other => panic!(
            "{label}: expected restricted rejection, got {other:?} ({})",
            err.message
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_age_profile_enforces_zero_plaintext_and_pacer_patch() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().to_path_buf();
    let stale_config = home.join("config.yaml");
    std::fs::write(&stale_config, "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    assert!(stale_config.exists());

    #[allow(deprecated, reason = "SiX backend issues x25519 Age identities")]
    let identity = x25519::Identity::generate();
    let secret = identity.to_string();
    let plain_yaml = b"proxies:\n  - name: secret-node\n    type: direct\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - secret-node\nrules:\n  - MATCH,Proxy\n";
    let armored = age::encrypt_and_armor(&identity.to_public(), plain_yaml).unwrap();
    let profile_path = home.join("managed.yaml");
    std::fs::write(&profile_path, &armored).unwrap();
    let profile_ref = ProfileRef {
        path: profile_path.to_str().unwrap().to_string(),
    };

    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    let control = Control::new(engine, bus, ControlOptions::default());
    control
        .core_init(CoreInitParams {
            home: home.to_str().unwrap().to_string(),
            sdk_int: None,
        })
        .await
        .unwrap();

    control
        .six_set_age_secret_key(SetAgeSecretKeyParams {
            key: secret.expose_secret().to_string(),
        })
        .await
        .unwrap();

    control
        .config_apply(ConfigApplyParams {
            profile: Some(profile_ref.clone()),
            overlay: Some(Json::from(json!({ "mixed-port": 0 }))),
            managed: true,
            ..ConfigApplyParams::default()
        })
        .await
        .unwrap();

    assert!(
        !stale_config.exists(),
        "managed config.apply must delete stale config.yaml and write nothing plaintext"
    );
    assert_eq!(
        std::fs::read_to_string(&profile_path).unwrap(),
        armored,
        "managed profile on disk must remain Age-armored"
    );

    assert_restricted(
        control
            .config_decrypt(ConfigDecryptParams {
                profile: profile_ref.clone(),
                key: secret.expose_secret().to_string(),
                output: Output::Inline { inline: true },
            })
            .await
            .unwrap_err(),
        "config.decrypt",
    );
    assert_restricted(
        control
            .config_read(ConfigReadParams {
                profile: profile_ref.clone(),
                output: Output::Inline { inline: true },
            })
            .await
            .unwrap_err(),
        "config.read",
    );
    assert_restricted(
        control
            .profile_build(ProfileBuildParams {
                profile: profile_ref,
                overlay: Json::from(json!({})),
                output: Output::Inline { inline: true },
            })
            .await
            .unwrap_err(),
        "profile.build",
    );
    assert_restricted(
        control
            .proxy_definition(ProxyDefinitionParams {
                name: "secret-node".to_string(),
            })
            .await
            .unwrap_err(),
        "proxy.definition",
    );

    control
        .config_patch(ConfigPatchParams {
            upload_limit: Some(512_000),
            download_limit: Some(1_024_000),
            ..ConfigPatchParams::default()
        })
        .await
        .unwrap();
    let state = control.config_general(Empty {}).await.unwrap();
    assert_eq!(state.upload_limit, 512_000);
    assert_eq!(state.download_limit, 1_024_000);

    control.shutdown().await;
}
