use super::*;
use std::sync::atomic::{AtomicUsize,Ordering};
const TOKEN:&str="123:abcdefghijklmnopqrst_fixture";

#[derive(Default)]
struct Memory{
    stored:Mutex<Option<(u64,Stored)>>,
    locked:AtomicBool,commits:AtomicUsize,locks:AtomicUsize,fail:AtomicBool,
}
struct FakeVault(Arc<Memory>);
struct FakeJournal{memory:Arc<Memory>,seen:Option<u64>}
impl Drop for FakeJournal{fn drop(&mut self){self.memory.locked.store(false,Ordering::Release);}}
impl Journal for FakeJournal{
    fn load(&mut self)->Result<Option<Stored>>{
        let state=self.memory.stored.lock().unwrap();
        self.seen=state.as_ref().map(|(revision,_)|*revision);
        Ok(state.as_ref().map(|(_,record)|record.clone()))
    }
    fn revision(&self)->Option<String>{self.seen.map(|n|format!("{n:064x}"))}
    fn check(&self)->Result<()>{
        if self.memory.stored.lock().unwrap().as_ref().map(|(revision,_)|*revision)!=self.seen{
            return Err("changed");
        }
        Ok(())
    }
    fn commit(&mut self,record:&Stored)->Result<()>{
        record.validate()?;
        if self.memory.fail.load(Ordering::Acquire){return Err("synthetic persistence failure");}
        let mut state=self.memory.stored.lock().unwrap();
        if state.as_ref().map(|(revision,_)|*revision)!=self.seen{return Err("changed");}
        let revision=self.seen.unwrap_or_default()+1;
        *state=Some((revision,record.clone()));self.seen=Some(revision);
        self.memory.commits.fetch_add(1,Ordering::SeqCst);Ok(())
    }
}
impl Vault for FakeVault{
    fn peek(&self)->Result<Option<(String,Stored)>>{
        Ok(self.0.stored.lock().unwrap().as_ref().map(|(revision,record)|(format!("{revision:064x}"),record.clone())))
    }
    fn lock(&self)->Result<Box<dyn Journal>>{
        if self.0.locked.swap(true,Ordering::AcqRel){return Err("busy");}
        self.0.locks.fetch_add(1,Ordering::SeqCst);
        Ok(Box::new(FakeJournal{memory:self.0.clone(),seen:None}))
    }
}
#[derive(Default)]
struct FakeTransport{
    batches:Mutex<VecDeque<std::result::Result<Vec<Update>,Failure>>>,
    offsets:Mutex<Vec<Option<u64>>>,limits:Mutex<Vec<usize>>,replies:Mutex<Vec<Reply>>,
    reply_error:Mutex<Option<Failure>>,
}
impl Transport for FakeTransport{
    fn poll(&self,token:&str,after:Option<u64>,limit:usize)->std::result::Result<Vec<Update>,Failure>{
        assert!(telegram::valid_token(token));
        assert!((1..=MAX_UPDATES).contains(&limit));
        self.offsets.lock().unwrap().push(after);
        self.limits.lock().unwrap().push(limit);
        self.batches.lock().unwrap().pop_front().unwrap_or_else(||Ok(vec![]))
    }
    fn reply(&self,_:&str,chat:i64,reply:Reply)->std::result::Result<(),Failure>{
        assert_eq!(chat,42);
        self.replies.lock().unwrap().push(reply);
        self.reply_error.lock().unwrap().take().map_or(Ok(()),Err)
    }
}
struct FakeReduction{
    memory:Arc<Memory>,effects:OperationAdmission,stops:AtomicUsize,
    choices:Mutex<Vec<(Target,String)>>,reductions:Mutex<Vec<Target>>,
}
impl Reduction for FakeReduction{
    fn active(&self)->bool{self.effects.is_open()}
    fn emergency_stop(&self)->bool{
        // Verify the exact effect is fenced by a committed cursor/receipt
        // *before* the real reduction callback can begin.
        let state=self.memory.stored.lock().unwrap();
        let (_,record)=state.as_ref().unwrap();
        assert_eq!(record.audit.back().unwrap().outcome,Outcome::Admitted);
        assert_eq!(record.audit.back().unwrap().kind,Kind::EmergencyStop);
        assert!(record.cursor.is_some());
        drop(state);
        self.stops.fetch_add(1,Ordering::SeqCst);
        self.effects.close();true
    }
    fn targets(&self)->Vec<(Target,String)>{self.choices.lock().unwrap().clone()}
    fn reduce(&self,target:&Target)->Reduced{
        let state=self.memory.stored.lock().unwrap();
        let record=&state.as_ref().unwrap().1;
        assert_eq!(record.audit.back().unwrap().outcome,Outcome::Admitted);
        assert!(record.cursor.is_some());
        drop(state);
        let mut choices=self.choices.lock().unwrap();
        if !choices.iter().any(|(choice,_)|choice==target){return Reduced::Refused;}
        self.reductions.lock().unwrap().push(target.clone());
        if matches!(target,Target::Schedule(_)){Reduced::Paused}else{
            choices.retain(|(choice,_)|choice!=target);
            Reduced::StopRequested
        }
    }
}
struct Fixture{
    memory:Arc<Memory>,vault:Arc<FakeVault>,transport:Arc<FakeTransport>,
    reduction:Arc<FakeReduction>,effects:OperationAdmission,
}
impl Fixture{
    fn new(memory:Arc<Memory>)->Self{
        let effects=OperationAdmission::default();
        Self{memory:memory.clone(),vault:Arc::new(FakeVault(memory.clone())),
            transport:Arc::new(FakeTransport::default()),
            reduction:Arc::new(FakeReduction{memory,effects:effects.clone(),stops:AtomicUsize::new(0),
                choices:Mutex::new(Vec::new()),reductions:Mutex::new(Vec::new())}),
            effects}
    }
    fn fresh()->Self{Self::new(Arc::default())}
    fn loop_at(&self,enabled_at:u64)->Loop{
        let mut journal=self.vault.lock().unwrap();
        let record=journal.load().unwrap().unwrap_or_else(||Stored::configure(None,TOKEN.into(),vec![42]).unwrap());
        journal.commit(&record).unwrap();
        Loop{journal,record,enabled_at,transport:self.transport.clone(),reduction:self.reduction.clone(),
            effects:self.effects.clone(),cancel:Arc::new(AtomicBool::new(false)),
            visible:Arc::new(Mutex::new(Visible::default())),pace:Pace::default(),selected:Vec::new(),
            _permit:self.effects.begin().unwrap()}
    }
    fn batch(&self,rows:Vec<Update>){self.transport.batches.lock().unwrap().push_back(Ok(rows));}
    fn record(&self)->Stored{self.memory.stored.lock().unwrap().as_ref().unwrap().1.clone()}
}
fn update(id:u64,chat:i64,date:u64,command:Command)->Update{
    Update{id,chat:Some(chat),date:Some(date),command}
}
fn outcomes(record:&Stored)->Vec<Outcome>{record.audit.iter().map(|a|a.outcome).collect()}

#[test]
fn telegram_disabled_and_missing_consent_never_poll_or_write(){
    let f=Fixture::fresh();
    let owner=Controller::new(f.vault.clone(),f.transport.clone(),f.reduction.clone(),f.effects.clone());
    assert_eq!(owner.status().unwrap()["enabled"],false);
    assert!(owner.action(Action::Enable{token:TOKEN.into(),chat_ids:"42".into(),consent:false,targets:String::new()}).is_err());
    assert!(owner.action(Action::EnableSaved{revision:"fixture".into(),consent:false,targets:String::new()}).is_err());
    assert_eq!(f.memory.locks.load(Ordering::SeqCst),0);
    assert_eq!(f.memory.commits.load(Ordering::SeqCst),0);
    assert!(f.transport.offsets.lock().unwrap().is_empty());
    for value in ["","-1","0","042","42,42","42,","1,2,3,4,5,6,7,8,9","chat name"]{
        assert!(parse_chats(value).is_err(),"{value}");
    }
    assert_eq!(parse_chats("42, 123").unwrap(),vec![42,123]);
    let old=Stored::configure(None,TOKEN.into(),vec![42]).unwrap();
    assert!(Stored::configure(Some(old),"124:abcdefghijklmnopqrst_fixture".into(),vec![42]).is_err());
    for forbidden in ["telegram_start","telegram_approve","telegram_set_profile"]{
        assert!(serde_json::from_value::<Action>(json!({"action":forbidden})).is_err());
    }
    assert!(serde_json::from_value::<Action>(json!({"action":"telegram_enable","token":TOKEN,"chat_ids":"42","consent":true,"command":"start"})).is_err());
}

#[test]
fn telegram_allowlist_freshness_quota_and_actual_reduction_order(){
    let f=Fixture::fresh();
    let mut owner=f.loop_at(100);
    let at=Instant::now();
    f.batch(vec![
        update(1,99,101,Command::EmergencyStop),
        update(2,42,100,Command::EmergencyStop),
        update(3,42,101,Command::Status),
        update(4,42,101,Command::Denied),
    ]);
    assert!(matches!(owner.step(102,at).unwrap(),Step::Continue(_)));
    assert_eq!(*f.transport.replies.lock().unwrap(),vec![Reply::Active]);
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),0);
    assert_eq!(outcomes(&f.record()),vec![Outcome::UnknownChat,Outcome::Stale,Outcome::Status,Outcome::RateLimited]);
    f.batch(vec![update(5,42,103,Command::Denied)]);
    owner.step(104,at+Duration::from_secs(5)).unwrap();
    f.batch(vec![update(6,42,105,Command::Pause)]);
    owner.step(106,at+Duration::from_secs(10)).unwrap();
    f.batch(vec![update(7,42,107,Command::Stop)]);
    owner.step(108,at+Duration::from_secs(15)).unwrap();
    assert_eq!(*f.transport.replies.lock().unwrap(),vec![Reply::Active,Reply::Denied,Reply::Denied,Reply::Denied]);
    // Emergency stop isn't starved by the ordinary reply rate limit.
    f.batch(vec![update(8,42,108,Command::EmergencyStop),update(9,42,108,Command::Status)]);
    assert!(matches!(owner.step(109,at+Duration::from_secs(16)).unwrap(),Step::Stop));
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),1);
    assert!(!f.effects.is_open());assert!(!f.effects.is_drained());
    let record=f.record();
    assert_eq!(record.cursor,Some(8));assert_eq!(record.audit.back().unwrap().outcome,Outcome::ShutdownRequested);
    let view=owner.visible.lock().unwrap().json().to_string();
    assert!(!view.contains(TOKEN)&&!view.contains("fixture")&&!view.contains("chat_id")&&!view.contains("update_id"));
    assert_eq!(f.transport.replies.lock().unwrap().len(),4,"no network reply after closing admission");
    drop(owner);assert!(f.effects.is_drained());
    // Fresh runtime and a new session with the same vault cannot replay the
    // previously admitted shutdown, even if the upstream returns it again.
    let restarted=Fixture::new(f.memory.clone());
    let mut next=restarted.loop_at(100);
    restarted.batch(vec![update(8,42,108,Command::EmergencyStop)]);
    next.step(110,Instant::now()).unwrap();
    assert_eq!(restarted.reduction.stops.load(Ordering::SeqCst),0);
    assert_eq!(restarted.transport.offsets.lock().unwrap().as_slice(),&[Some(8)]);
    assert_eq!(restarted.record().audit.back().unwrap().outcome,Outcome::Replay);
}
#[test]
fn telegram_persistence_failure_or_changed_vault_prevents_effect(){
    let f=Fixture::fresh();
    let mut worker=f.loop_at(100);
    f.batch(vec![update(1,42,101,Command::EmergencyStop)]);
    f.memory.fail.store(true,Ordering::Release);
    assert!(worker.step(102,Instant::now()).is_err());
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),0);
    assert_eq!(f.record().cursor,None);
    f.memory.fail.store(false,Ordering::Release);
    // An external change must be detected before a further poll.
    f.memory.stored.lock().unwrap().as_mut().unwrap().0+=1;
    assert!(worker.step(102,Instant::now()).is_err());
    assert_eq!(f.transport.offsets.lock().unwrap().len(),1);
}

#[test]
fn telegram_backoff_is_persistent_and_replies_never_replay(){
    let f=Fixture::fresh();
    let mut worker=f.loop_at(100);
    f.transport.batches.lock().unwrap().push_back(Err(Failure::RateLimited(180)));
    assert!(matches!(worker.step(101,Instant::now()).unwrap(),Step::Continue(d) if d==Duration::from_secs(180)));
    assert_eq!(f.record().not_before,281);
    drop(worker);
    let restarted=Fixture::new(f.memory.clone());
    let mut worker=restarted.loop_at(200);
    assert!(matches!(worker.step(280,Instant::now()).unwrap(),Step::Continue(d) if d==Duration::from_secs(1)));
    assert!(restarted.transport.offsets.lock().unwrap().is_empty());
    restarted.batch(vec![update(1,42,281,Command::Status)]);
    *restarted.transport.reply_error.lock().unwrap()=Some(Failure::Failed);
    assert!(matches!(worker.step(282,Instant::now()).unwrap(),Step::Continue(_)));
    let stored=restarted.record();
    assert_eq!(stored.cursor,Some(1));
    assert_eq!(stored.audit.back().unwrap().outcome,Outcome::ReplyFailed);
    restarted.batch(vec![update(1,42,281,Command::Status)]);
    worker.step(stored.not_before+1,Instant::now()+Duration::from_secs(300)).unwrap();
    assert_eq!(restarted.transport.replies.lock().unwrap().len(),1);
    restarted.transport.batches.lock().unwrap().push_back(Err(Failure::RateLimited(7200)));
    assert!(matches!(worker.step(1000,Instant::now()).unwrap(),Step::Stop));
    assert_eq!(restarted.record().not_before,8200);
}

#[test]
fn telegram_reply_failure_preserves_backoff_and_drains_emergency_only(){
    for (failure,seconds,outcome) in [
        (Failure::Failed,6,Outcome::ReplyFailed),
        (Failure::RateLimited(180),180,Outcome::ReplyRateLimited),
        (Failure::RateLimited(7200),7200,Outcome::ReplyRateLimited),
    ]{
        let f=Fixture::fresh();
        let mut worker=f.loop_at(100);
        let schedule=Target::Schedule("fixture-schedule".into());
        *f.reduction.choices.lock().unwrap()=vec![(schedule.clone(),"fixture".into())];
        worker.selected=vec![schedule.clone()];
        *f.transport.reply_error.lock().unwrap()=Some(failure);
        f.batch(vec![update(1,42,101,Command::Status),
            update(2,42,101,Command::Target(schedule)),
            update(3,99,101,Command::EmergencyStop),
            update(4,42,100,Command::EmergencyStop),
            update(5,42,101,Command::Status),
            update(6,42,101,Command::EmergencyStop),
            update(7,42,101,Command::Status)]);
        // The ordinary reply interval can elapse while draining the batch;
        // it must not reopen network admission after a failed send.
        let ticks=std::cell::Cell::new(0u64);
        let at=Instant::now();
        assert!(matches!(worker.step_with_clock(||{
            let n=ticks.get();ticks.set(n+1);
            Ok((102,at+Duration::from_secs(n*MIN_REPLY_SECONDS)))
        }).unwrap(),Step::Stop));
        assert_eq!(*f.transport.replies.lock().unwrap(),vec![Reply::Active]);
        assert!(f.reduction.reductions.lock().unwrap().is_empty());
        assert_eq!(f.reduction.stops.load(Ordering::SeqCst),1);
        let stored=f.record();
        assert_eq!(stored.cursor,Some(6));
        assert_eq!(stored.not_before,102+seconds);
        assert_eq!(outcomes(&stored),vec![Outcome::Status,outcome,Outcome::RateLimited,
            Outcome::UnknownChat,Outcome::Stale,Outcome::RateLimited,Outcome::Admitted,Outcome::ShutdownRequested]);
        drop(worker);
        let restarted=Fixture::new(f.memory.clone());
        let mut next=restarted.loop_at(102);
        assert!(matches!(next.step(stored.not_before-1,Instant::now()).unwrap(),Step::Continue(d) if d.as_secs()==1));
        assert!(restarted.transport.offsets.lock().unwrap().is_empty());
    }
}

#[test]
fn telegram_long_reply_quota_stops_after_draining_ineligible_updates(){
    let f=Fixture::fresh();
    let mut worker=f.loop_at(100);
    *f.transport.reply_error.lock().unwrap()=Some(Failure::RateLimited(7200));
    f.batch(vec![update(1,42,101,Command::Status),update(2,42,100,Command::EmergencyStop),
        update(3,42,101,Command::Status)]);
    assert!(matches!(worker.step(102,Instant::now()).unwrap(),Step::Stop));
    assert_eq!(f.record().not_before,7302);
    assert_eq!(f.record().cursor,Some(3));
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),0);
    assert_eq!(*f.transport.replies.lock().unwrap(),vec![Reply::Active]);
    assert_eq!(worker.visible.lock().unwrap().last,"quota_requires_reenable");
}

#[test]
fn telegram_oversized_batches_shrink_without_skipping_updates(){
    let f=Fixture::fresh();
    let mut worker=f.loop_at(100);
    let at=Instant::now();
    f.batch(vec![update(20,99,101,Command::Denied)]);
    worker.step(102,at).unwrap();
    for _ in 0..3{f.transport.batches.lock().unwrap().push_back(Err(Failure::ResponseTooLarge));}
    f.batch(vec![update(21,99,103,Command::Denied)]);
    worker.step(104,at).unwrap();
    assert_eq!(f.record().cursor,Some(21));
    assert_eq!(*f.transport.limits.lock().unwrap(),vec![10,10,5,2,1]);
    assert_eq!(*f.transport.offsets.lock().unwrap(),vec![None,Some(20),Some(20),Some(20),Some(20)]);
    f.batch(vec![update(22,42,105,Command::EmergencyStop)]);
    assert!(matches!(worker.step(106,at).unwrap(),Step::Stop));
    assert_eq!(f.record().cursor,Some(22));
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),1);
    assert_eq!(f.transport.limits.lock().unwrap().last(),Some(&1));
    assert_eq!(f.transport.offsets.lock().unwrap().last(),Some(&Some(21)));
    assert!(f.transport.replies.lock().unwrap().is_empty());
}

#[test]
fn telegram_oversized_singleton_keeps_cursor_and_obeys_backoff(){
    let f=Fixture::fresh();
    let mut worker=f.loop_at(100);
    let at=Instant::now();
    f.batch(vec![update(20,99,101,Command::Denied)]);
    worker.step(102,at).unwrap();
    for _ in 0..4{f.transport.batches.lock().unwrap().push_back(Err(Failure::ResponseTooLarge));}
    assert!(matches!(worker.step(104,at).unwrap(),Step::Continue(d) if d.as_secs()==6));
    assert_eq!(f.record().cursor,Some(20));
    assert_eq!(f.record().cursor_at,Some(102));
    assert_eq!(f.record().not_before,110);
    assert_eq!(f.record().audit.back().unwrap().outcome,Outcome::PollFailed);
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),0);
    assert_eq!(*f.transport.limits.lock().unwrap(),vec![10,10,5,2,1]);
    assert!(matches!(worker.step(109,at).unwrap(),Step::Continue(d) if d.as_secs()==1));
    assert_eq!(f.transport.offsets.lock().unwrap().len(),5);
    f.batch(vec![update(21,42,105,Command::EmergencyStop)]);
    assert!(matches!(worker.step(110,at).unwrap(),Step::Stop));
    assert_eq!(f.record().cursor,Some(21));
    assert_eq!(f.transport.offsets.lock().unwrap().last(),Some(&Some(20)));
    assert_eq!(f.transport.limits.lock().unwrap().last(),Some(&1));
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),1);
}

#[test]
fn telegram_shrink_stops_on_quota_or_invalid_batch(){
    let f=Fixture::fresh();
    let mut worker=f.loop_at(100);
    let at=Instant::now();
    f.transport.batches.lock().unwrap().extend([Err(Failure::ResponseTooLarge),Err(Failure::RateLimited(180))]);
    assert!(matches!(worker.step(102,at).unwrap(),Step::Continue(d) if d.as_secs()==180));
    assert_eq!(f.record().not_before,282);
    assert_eq!(*f.transport.limits.lock().unwrap(),vec![10,5]);
    assert_eq!(f.record().cursor,None);
    f.batch((1..=6).map(|id|update(id,42,281,Command::EmergencyStop)).collect());
    worker.step(282,at).unwrap();
    assert_eq!(f.record().cursor,None);
    assert_eq!(f.record().audit.back().unwrap().outcome,Outcome::InvalidBatch);
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),0);
}

#[test]
fn telegram_expired_cursor_rebases_durably_and_rejects_previous_epoch_replay(){
    let f=Fixture::fresh();
    let mut worker=f.loop_at(100);
    let at=Instant::now();
    f.batch(vec![update(900,42,101,Command::Status)]);
    worker.step(102,at).unwrap();
    let expiry=102+CURSOR_MAX_AGE;
    // Neither empty polls nor replay receipts renew cursor age.
    worker.step(expiry-2,at).unwrap();
    f.batch(vec![update(900,42,101,Command::Status)]);
    worker.step(expiry-1,at).unwrap();
    assert_eq!(f.record().cursor_at,Some(102));
    assert_eq!(f.record().consumed_through,102);
    // A failed durable rebase must prevent even the unoffset request.
    f.memory.fail.store(true,Ordering::Release);
    assert!(worker.step(expiry,at).is_err());
    assert_eq!(f.transport.offsets.lock().unwrap().len(),3);
    assert_eq!(f.record().cursor,Some(900));
    f.memory.fail.store(false,Ordering::Release);
    drop(worker);
    let restarted=Fixture::new(f.memory.clone());
    let mut worker=restarted.loop_at(100);
    worker.step(expiry,at).unwrap();
    assert_eq!(*restarted.transport.offsets.lock().unwrap(),vec![None]);
    let rebased=restarted.record();
    assert_eq!(rebased.cursor,None);
    assert_eq!(rebased.cursor_at,None);
    assert_eq!(rebased.replay_through,102);
    assert_eq!(rebased.consumed_through,0);
    drop(worker);
    // A wall-clock regression after restart cannot make an already consumed
    // command fresh again, even though the old numeric cursor is gone.
    let restarted=Fixture::new(f.memory.clone());
    let mut worker=restarted.loop_at(100);
    restarted.batch(vec![update(900,42,101,Command::Status)]);
    worker.step(103,at).unwrap();
    assert!(restarted.transport.replies.lock().unwrap().is_empty());
    assert_eq!(restarted.record().audit.back().unwrap().outcome,Outcome::Stale);
    // The next real epoch may use a smaller ID. Fresh authorized commands
    // are admitted, with the new cursor committed before shutdown.
    let now=103+7*24*60*60;
    restarted.batch(vec![update(4,42,now-1,Command::EmergencyStop)]);
    assert!(matches!(worker.step(now,at).unwrap(),Step::Stop));
    assert_eq!(*restarted.transport.offsets.lock().unwrap(),vec![None,None]);
    assert_eq!(restarted.record().cursor,Some(4));
    assert_eq!(restarted.record().cursor_at,Some(now));
    assert_eq!(restarted.reduction.stops.load(Ordering::SeqCst),1);
}

#[test]
fn telegram_legacy_cursor_loads_without_sending_unknown_age_offset(){
    let f=Fixture::fresh();
    let legacy:Stored=serde_json::from_value(json!({"schema":1,"token":TOKEN,"chats":[42],
        "cursor":900,"audit":[{"unix_seconds":101,"kind":"status","outcome":"status"}],
        "not_before":201})).unwrap();
    legacy.validate().unwrap();
    assert_eq!(legacy.cursor_at,None);
    *f.memory.stored.lock().unwrap()=Some((1,legacy));
    let mut worker=f.loop_at(200);
    assert!(matches!(worker.step(200,Instant::now()).unwrap(),Step::Continue(d) if d.as_secs()==1));
    assert!(f.transport.offsets.lock().unwrap().is_empty());
    f.batch(vec![update(2,42,201,Command::EmergencyStop)]);
    assert!(matches!(worker.step(202,Instant::now()).unwrap(),Step::Stop));
    assert_eq!(*f.transport.offsets.lock().unwrap(),vec![None]);
    assert_eq!(f.record().cursor,Some(2));
    assert_eq!(f.record().replay_through,200);
    assert_eq!(f.record().cursor_at,Some(202));
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),1);
}

#[test]
fn telegram_audit_is_bounded_and_invalid_batches_never_execute(){
    let f=Fixture::fresh();
    let mut worker=f.loop_at(100);
    let at=Instant::now();
    for i in 1..=80{
        f.batch(vec![update(i,99,101,Command::EmergencyStop)]);
        worker.step(102,at).unwrap();
    }
    assert_eq!(f.record().audit.len(),MAX_AUDIT);
    assert_eq!(f.record().cursor,Some(80));
    f.batch(vec![update(82,42,101,Command::EmergencyStop),update(81,42,101,Command::Status)]);
    assert!(matches!(worker.step(102,at).unwrap(),Step::Continue(_)));
    assert_eq!(f.record().cursor,Some(80));
    assert_eq!(f.record().audit.back().unwrap().outcome,Outcome::InvalidBatch);
    assert_eq!(f.reduction.stops.load(Ordering::SeqCst),0);
}

#[test]
fn telegram_disable_and_runtime_close_join_or_drain_the_owned_worker(){
    let f=Fixture::fresh();
    let owner=Controller::new(f.vault.clone(),f.transport.clone(),f.reduction.clone(),f.effects.clone());
    owner.action(Action::Enable{token:TOKEN.into(),chat_ids:"42".into(),consent:true,targets:String::new()}).unwrap();
    let end=Instant::now()+Duration::from_secs(3);
    while f.transport.offsets.lock().unwrap().is_empty(){assert!(Instant::now()<end);thread::yield_now();}
    assert!(!f.effects.is_drained());
    owner.action(Action::Disable).unwrap();
    assert!(f.effects.is_drained());assert_eq!(owner.status().unwrap()["enabled"],false);
    let count=f.transport.offsets.lock().unwrap().len();
    thread::sleep(Duration::from_millis(250));
    assert_eq!(f.transport.offsets.lock().unwrap().len(),count);
    let revision=owner.status().unwrap()["saved_revision"].as_str().unwrap().to_owned();
    assert!(owner.action(Action::EnableSaved{revision:"wrong".into(),consent:true,targets:String::new()}).is_err());
    owner.action(Action::EnableSaved{revision,consent:true,targets:String::new()}).unwrap();
    f.effects.close();
    let until=Instant::now()+Duration::from_secs(3);
    while !f.effects.is_drained(){assert!(Instant::now()<until);thread::yield_now();}
    assert_eq!(owner.status().unwrap()["enabled"],false);
    assert!(owner.action(Action::Enable{token:TOKEN.into(),chat_ids:"42".into(),consent:true,targets:String::new()}).is_err());
}

#[cfg(windows)]
#[test]
fn telegram_private_journal_persists_cursor_and_rejects_concurrent_owners(){
    let root=crate::test_state_base().join(format!("telegram-fixture-{}",agent_bridge_missions::operator::random_token_hex(16)));
    agent_bridge_lifecycle::initialize_operator_settings(&root).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    let _cleanup=Cleanup(root.clone());
    let vault=windows::PrivateVault::open(&root).unwrap();
    assert!(vault.peek().unwrap().is_none());
    let mut journal=vault.lock().unwrap();
    assert!(journal.load().unwrap().is_none());
    let mut record=Stored::configure(None,TOKEN.into(),vec![42]).unwrap();
    record.cursor=Some(99);record.cursor_at=Some(123);record.consumed_through=123;
    record.replay_through=100;record.add(123,Kind::EmergencyStop,Outcome::Admitted);
    journal.commit(&record).unwrap();
    let revision=journal.revision().unwrap();
    let raw=agent_bridge_lifecycle::read_operator_setting(&root,VAULT_FILE).unwrap();
    assert!(!raw.windows(TOKEN.len()).any(|w|w==TOKEN.as_bytes()));
    assert!(vault.lock().is_err(),"second owner must be fenced");
    drop(journal);
    let mut fresh=vault.lock().unwrap();
    let restored=fresh.load().unwrap().unwrap();
    assert_eq!(fresh.revision().as_deref(),Some(revision.as_str()));
    assert_eq!(restored.cursor,Some(99));
    assert_eq!(restored.cursor_at,Some(123));
    assert_eq!(restored.consumed_through,123);
    assert_eq!(restored.replay_through,100);
    assert_eq!(restored.audit.back().unwrap().outcome,Outcome::Admitted);
}

#[test]
fn telegram_targets_require_exact_generation_selection_and_durable_cursor(){
    let f=Fixture::fresh();
    let schedule=Target::Schedule("fixture-schedule".into());
    let run=Target::Agent("a".repeat(32));
    let other=Target::Agent("b".repeat(32));
    let loop_target=Target::Loop("c".repeat(32));
    let choices=vec![schedule.clone(),run.clone(),other.clone(),loop_target.clone()];
    *f.reduction.choices.lock().unwrap()=choices.iter().cloned().map(|t|(t,"fixture".into())).collect();
    let raw=format!("{};{};{}",schedule.command(),run.command(),loop_target.command());
    assert_eq!(select_targets(&raw,&choices).unwrap(),vec![schedule.clone(),run.clone(),loop_target.clone()]);
    for bad in ["/pause".to_owned(),"/stop".into(),"/start".into(),
        "/pause schedule absent".into(),format!("{};{}",run.command(),run.command()),
        "x".repeat(513)] {
        assert!(select_targets(&bad,&choices).is_err());
    }
    let owner=Controller::new(f.vault.clone(),f.transport.clone(),f.reduction.clone(),f.effects.clone());
    assert!(owner.action(Action::Enable{token:TOKEN.into(),chat_ids:"42".into(),consent:true,
        targets:"/pause schedule absent".into()}).is_err());
    assert_eq!(f.memory.commits.load(Ordering::SeqCst),0);
    let mut worker=f.loop_at(100);
    worker.selected=select_targets(&raw,&choices).unwrap();
    let at=Instant::now();
    f.batch(vec![update(1,99,101,Command::Target(run.clone())),
        update(2,42,100,Command::Target(schedule.clone())),
        update(3,42,101,Command::Target(other.clone()))]);
    worker.step(102,at).unwrap();
    assert!(f.reduction.reductions.lock().unwrap().is_empty());
    assert_eq!(f.record().cursor,Some(3));
    assert_eq!(outcomes(&f.record()),vec![Outcome::UnknownChat,Outcome::Stale,Outcome::Denied]);

    f.batch(vec![update(4,42,103,Command::Target(schedule.clone())),
        update(5,42,103,Command::Target(run.clone()))]);
    worker.step(104,at+Duration::from_secs(5)).unwrap();
    assert_eq!(*f.reduction.reductions.lock().unwrap(),vec![schedule.clone()]);
    assert_eq!(f.record().cursor,Some(5));
    assert_eq!(f.record().audit.back().unwrap().outcome,Outcome::RateLimited);

    f.batch(vec![update(6,42,105,Command::Target(run.clone()))]);
    worker.step(106,at+Duration::from_secs(10)).unwrap();
    assert_eq!(*f.reduction.reductions.lock().unwrap(),vec![schedule.clone(),run.clone()]);
    f.batch(vec![update(7,42,107,Command::Target(run.clone()))]);
    worker.step(108,at+Duration::from_secs(15)).unwrap();
    assert_eq!(f.record().audit.back().unwrap().outcome,Outcome::Denied);
    // A newly observed run is not part of the already consented set.
    f.batch(vec![update(8,42,109,Command::Target(other.clone()))]);
    worker.step(110,at+Duration::from_secs(20)).unwrap();
    assert_eq!(f.record().audit.back().unwrap().outcome,Outcome::Denied);
    f.batch(vec![update(9,42,111,Command::Target(loop_target.clone()))]);
    worker.step(112,at+Duration::from_secs(25)).unwrap();
    assert_eq!(*f.reduction.reductions.lock().unwrap(),vec![schedule.clone(),run.clone(),loop_target.clone()]);
    assert_eq!(*f.transport.replies.lock().unwrap(),vec![Reply::Denied,Reply::Paused,
        Reply::StopRequested,Reply::Denied,Reply::Denied,Reply::StopRequested]);
    let audit=serde_json::to_string(&f.record().audit).unwrap();
    assert!(!audit.contains("fixture-schedule")&&!audit.contains(&"a".repeat(32))&&!audit.contains(TOKEN));
    assert!(f.effects.is_open(),"targeted reductions must not close the generation");
    // Failed persistence never reaches the selected native callback.
    f.batch(vec![update(10,42,113,Command::Target(schedule.clone()))]);
    f.memory.fail.store(true,Ordering::Release);
    assert!(worker.step(114,at+Duration::from_secs(30)).is_err());
    assert_eq!(f.record().cursor,Some(9));
    assert_eq!(f.reduction.reductions.lock().unwrap().len(),3);
    f.memory.fail.store(false,Ordering::Release);
    drop(worker);
    let restarted=Fixture::new(f.memory.clone());
    *restarted.reduction.choices.lock().unwrap()=vec![(schedule.clone(),"fixture".into())];
    let mut next=restarted.loop_at(110);
    restarted.batch(vec![update(9,42,111,Command::Target(loop_target)),
        update(10,42,113,Command::Target(schedule))]);
    next.step(114,Instant::now()).unwrap();
    assert!(restarted.reduction.reductions.lock().unwrap().is_empty());
    assert_eq!(restarted.record().cursor,Some(10));
    assert_eq!(restarted.record().audit.back().unwrap().outcome,Outcome::Denied);
}
