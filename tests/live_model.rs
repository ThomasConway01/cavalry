// Written by Thomas Conway
//! Runs every role on a real model. Needs a running Ollama:
//!
//!     CAVALRY_TEST_MODEL=qwen3.5:4b cargo test --test live_model -- --ignored --nocapture

use std::sync::Arc;

use cavalry::action::Action;
use cavalry::bundle::Trigger;
use cavalry::engine::{Engine, Job, Llm};
use cavalry::logs::analyze::{Context, analyze};
use cavalry::logs::synthetic::{STUFFING, attack_log};
use cavalry::models::{Choice, FULL_CONTEXT, Model};
use cavalry::ollama::Ollama;
use cavalry::proposal::{EngineInfo, Role};

#[tokio::test]
#[ignore = "needs a running Ollama and CAVALRY_TEST_MODEL"]
async fn a_real_model_does_every_role() {
    let name = std::env::var("CAVALRY_TEST_MODEL").expect("set CAVALRY_TEST_MODEL");
    let log = attack_log(90);
    let context = Context {
        node: "web-01".into(),
        trigger: Trigger::Simulation,
        stack: vec!["nginx".into(), "linux".into()],
        note: None,
    };
    let incident = Arc::new(analyze(&log).bundle(context, 90).unwrap());
    let rules = vec![
        Action::block_ip(STUFFING[0].parse().unwrap()),
        Action::BlockPath { path: "/products".into(), prefix: false },
        Action::RateLimit { path: "/login".into(), per_minute: 10, burst: 5 },
    ];
    let choice = Choice {
        model: Model::unknown(&name, 0),
        context: FULL_CONTEXT,
        memory_mib: 0,
        fits: true,
    };
    let engine = Engine::Llm(Llm::new(Ollama::from_env().unwrap(), &choice, false).await.unwrap());

    for role in Role::ALL {
        let job = Job {
            task_id: "t-live".into(),
            role,
            incident: incident.clone(),
            rules: Arc::new(rules.clone()),
        };
        let proposal = engine.run(&job, |_| ()).await;
        println!(
            "\n{role}, {} ms\n{}",
            proposal.elapsed_ms,
            serde_json::to_string_pretty(&proposal).unwrap()
        );
        assert_eq!(proposal.check(), Ok(()));
        assert!(matches!(proposal.engine, EngineInfo::Ollama { .. }), "{}", proposal.summary);
    }
}
