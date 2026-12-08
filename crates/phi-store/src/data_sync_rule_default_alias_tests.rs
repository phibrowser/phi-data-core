//! The reserved identity of the default Space in the rule family
//! (`default_alias`): the decision alone, on the four tables that it reads.
//! The two-device witness is
//! `a_rule_of_the_default_space_reaches_the_other_device` in the runtime.
use super::*;

fn tables() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE space_mappings(local_ref_kind,local_ref_id,global_uuid);
         CREATE TABLE spaces(local_id,profile_id,visibility);
         CREATE TABLE profiles(local_id,availability,scope);
         CREATE TABLE entity_cursors(kind,identity,hidden,purged);",
    )
    .unwrap();
    db
}

#[test]
fn the_default_alias_follows_the_default_space_and_yields_to_a_mapping_row() {
    let db = tables();
    // No default Space on this device: the alias takes no sync.
    assert_eq!(default_alias(&db).unwrap(), Some(false));
    db.execute_batch(
        "INSERT INTO profiles VALUES('Default',0,0);
         INSERT INTO spaces VALUES('default-space','Default',0);
         INSERT INTO spaces VALUES('other','Default',0);",
    )
    .unwrap();
    assert_eq!(default_alias(&db).unwrap(), Some(true));

    // The default Space is hidden, or its Profile is not available.
    db.execute(
        "UPDATE spaces SET visibility=1 WHERE local_id='default-space'",
        [],
    )
    .unwrap();
    assert_eq!(default_alias(&db).unwrap(), Some(false));
    db.execute("UPDATE spaces SET visibility=0", []).unwrap();
    for availability in [1, 2] {
        db.execute("UPDATE profiles SET availability=?", [availability])
            .unwrap();
        assert_eq!(default_alias(&db).unwrap(), Some(false), "{availability}");
    }
    db.execute("UPDATE profiles SET availability=0", [])
        .unwrap();
    assert_eq!(default_alias(&db).unwrap(), Some(true));

    // The account hid or purged the Space of that identity. A cursor of
    // another kind or identity, and one that is neither, change nothing.
    db.execute_batch(
        "INSERT INTO entity_cursors VALUES(5,CAST('default-space' AS BLOB),1,1);
         INSERT INTO entity_cursors VALUES(2,CAST('other-space' AS BLOB),1,1);
         INSERT INTO entity_cursors VALUES(2,CAST('default-space' AS BLOB),0,0);",
    )
    .unwrap();
    assert_eq!(default_alias(&db).unwrap(), Some(true));
    for (hidden, purged) in [(1, 0), (0, 1)] {
        db.execute(
            "UPDATE entity_cursors SET hidden=?,purged=? WHERE kind=2 AND identity=CAST('default-space' AS BLOB)",
            [hidden, purged],
        )
        .unwrap();
        assert_eq!(
            default_alias(&db).unwrap(),
            Some(false),
            "{hidden} {purged}"
        );
    }
    db.execute("UPDATE entity_cursors SET hidden=0,purged=0", [])
        .unwrap();

    // A mapping row that names the identity decides instead, whatever it
    // maps; a row of another identity does not.
    db.execute(
        "INSERT INTO space_mappings VALUES(1,'other',CAST('account-space' AS BLOB))",
        [],
    )
    .unwrap();
    assert_eq!(default_alias(&db).unwrap(), Some(true));
    db.execute(
        "INSERT INTO space_mappings VALUES(0,'',CAST('default-space' AS BLOB))",
        [],
    )
    .unwrap();
    assert_eq!(default_alias(&db).unwrap(), None);
}
