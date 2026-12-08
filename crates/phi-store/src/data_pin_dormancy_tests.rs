use super::*;
use rusqlite::types::Value;

fn snapshot(db: &Connection) -> Vec<Vec<Value>> {
    [
        "SELECT * FROM tab_rows WHERE local_id='dormant'",
        "SELECT * FROM tab_assets WHERE tab_id='dormant' ORDER BY pane",
    ]
    .into_iter()
    .flat_map(|sql| {
        db.prepare(sql)
            .unwrap()
            .query_map([], |r| {
                (0..r.as_ref().column_count())
                    .map(|i| r.get(i))
                    .collect::<Result<Vec<Value>, _>>()
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    })
    .collect()
}

#[test]
fn historical_dormancy_survives_later_live_or_hidden_spaces_without_becoming_writable() {
    for visibility in [None, Some(0), Some(1)] {
        let f = fixture(2);
        let db = f.connection();
        db.execute(
            "INSERT INTO profiles VALUES('NoSpace','no-space-guid',NULL,NULL,NULL,0,0,0)",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,override_title,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,secondary_url,secondary_title,layout,last_seen,pin_lineage,pin_dormant,content_edited_at,location_edited_at,content_stamp,location_stamp,pin_owner_kind,pin_owner_id,revision,content_intent) SELECT 'dormant',3,source_type,title,url,override_title,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,'NoSpace',secondary_url,secondary_title,layout,last_seen,CAST('historical-dormant' AS BLOB),1,content_edited_at,location_edited_at,content_stamp,location_stamp,1,'NoSpace',revision,content_intent FROM tab_rows WHERE local_id='pin-a'", []).unwrap();
        db.execute("INSERT INTO tab_assets SELECT 'dormant',pane,format,bytes,width,height FROM tab_assets WHERE tab_id='pin-a'", []).unwrap();
        if let Some(visibility) = visibility {
            db.execute("INSERT INTO spaces SELECT 'later','NoSpace','Later','#abc','space',0,?,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'", [visibility]).unwrap();
        }
        let before = snapshot(&db);
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(before, snapshot(&store.db));
        let mut dormant_edit = edit(2, 119, Some("must not edit"), None);
        let Command::EditPin(edit) = &mut dormant_edit.command else {
            unreachable!()
        };
        edit.id = LocalTabId::new("dormant".into()).unwrap();
        edit.owner = Owner::Profile(LocalProfileId::new("NoSpace".into()).unwrap());
        let high = store.control.state().unwrap().high_water;
        assert!(matches!(
            store
                .execute_at(store.token(), &dormant_edit, date())
                .unwrap(),
            Outcome::Rejected {
                reason: Rejection::WrongOwner,
                ..
            }
        ));
        assert_eq!(store.control.state().unwrap().high_water, high);
        assert!(matches!(
            store
                .execute_at(
                    store.token(),
                    &super::edit(2, 120, Some("changed"), None),
                    date()
                )
                .unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(before, snapshot(&store.db));
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(before, snapshot(&store.db));
    }
}
