use phi_core::sync::space_deletion::{Cursor, LiveArrival, live};
use serde_json::{Value, json};
fn bytes(v: &Value) -> Option<Vec<u8>> {
    v.as_str().map(|s| s.as_bytes().to_vec())
}
#[test]
fn space_local_deletion_arrival_arm_matches_all_frozen_native_states() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/space-local-arrivals.json"
    ))
    .unwrap();
    for case in reference["cases"].as_array().unwrap() {
        let v = &case["before"];
        let c = Cursor {
            id: v["id"].as_str().map(str::to_owned),
            version: v["version"].as_i64().unwrap(),
            server: bytes(&v["server"]),
            reconciled: bytes(&v["reconciled"]),
            pending_apply: bytes(&v["pending_apply"]),
            pending_projection: bytes(&v["pending_projection"]),
            pending_delete: v["pending_delete"].as_bool().unwrap(),
            hidden: v["hidden"].as_bool().unwrap(),
            deleted: v["deleted"].as_i64(),
            refused: v["refused"].as_i64(),
            ..Default::default()
        };
        let p = live(
            c,
            LiveArrival {
                id: if case["empty_id"].as_bool().unwrap() {
                    ""
                } else {
                    "new-id"
                },
                version: if case["mode"] == 5 { 3 } else { 9 },
                body: b"arrival",
                locally_deleting: case["deleting"].as_bool().unwrap(),
                from_server: case["from_server"].as_bool().unwrap(),
                refused: case["mode"] == 3,
            },
            100,
        )
        .unwrap();
        let c = p.cursor;
        let text = |b: Option<Vec<u8>>| b.map(|b| String::from_utf8(b).unwrap());
        let actual = json!({"id":c.id,"version":c.version,"server":text(c.server),"reconciled":text(c.reconciled),"pending_apply":text(c.pending_apply),"pending_projection":text(c.pending_projection),"pending_delete":c.pending_delete,"hidden":c.hidden,"deleted":c.deleted,"refused":c.refused});
        assert_eq!(actual, case["after"], "{case}");
        assert_eq!(json!(!p.handled), case["unhandled"]);
        assert_eq!(json!(!p.clear_unreadable), case["unreadable"]);
        assert_eq!(case["refusal_count"], json!(usize::from(case["mode"] == 3)));
    }
}
