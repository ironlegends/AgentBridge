//! Native operator-owned Telegram reduction channel. Disabled on every runtime
//! generation; the only authority is explicit local consent to a fixed bot and
//! private chat allowlist. A committed encrypted cursor precedes every effect.
use agent_bridge_extensions::telegram::{self,Command,Failure,Reply,Target,Update,MAX_UPDATES};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{
    collections::VecDeque, fmt, path::Path,
    sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}},
    thread::{self,JoinHandle}, time::{Duration,Instant,SystemTime,UNIX_EPOCH},
};
use crate::operation_admission::{OperationAdmission,OperationPermit};

type Result<T>=std::result::Result<T,&'static str>;
const MAX_CHATS:usize=8;
const MAX_TARGETS:usize=8;
const MAX_CHOICES:usize=64;
const MAX_AUDIT:usize=64;
const FRESH_SECONDS:u64=120;
// Rebase before Telegram's week-long idle ID reset, with margin for the
// age of queued updates and bounded network requests.
const CURSOR_MAX_AGE:u64=5*24*60*60;
const MIN_POLL_SECONDS:u64=3;
const MIN_REPLY_SECONDS:u64=5;
const MAX_BACKOFF:u64=3600;
const VAULT_FILE:&str="telegram-control.dpapi";

#[derive(Clone,Copy,Serialize,Deserialize,Debug,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
enum Kind{Poll,Unknown,Status,Pause,Stop,EmergencyStop,Denied}
impl From<&Command> for Kind{
    fn from(command:&Command)->Self{match command{
        Command::Status=>Self::Status,Command::Pause=>Self::Pause,
        Command::Stop=>Self::Stop,Command::EmergencyStop=>Self::EmergencyStop,
        Command::Denied=>Self::Denied,
        Command::Target(Target::Schedule(_))=>Self::Pause,
        Command::Target(Target::Agent(_)|Target::Loop(_))=>Self::Stop,
    }}
}
#[derive(Clone,Copy,Serialize,Deserialize,Debug,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
enum Outcome{
    UnknownChat,Replay,Stale,RateLimited,Denied,Admitted,Cancelled,
    Status,ManagerUnavailable,ShutdownRequested,ShutdownUnavailable,
    ReplyFailed,ReplyRateLimited,PollFailed,InvalidBatch,
    Paused,StopRequested,ReductionUnconfirmed,
}
#[derive(Clone,Copy,Serialize,Deserialize,Debug,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Audit{unix_seconds:u64,kind:Kind,outcome:Outcome}

// No Debug or public serialization of this credential record. The cursor,
// consented allowlist and bounded audit history share one atomic DPAPI write.
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored{
    schema:u8,token:String,chats:Vec<i64>,cursor:Option<u64>,audit:VecDeque<Audit>,
    #[serde(default)] not_before:u64,
    // Age of the last poll that advanced the cursor, not of empty polls or
    // replay receipts. Missing on legacy records: do not send their offset.
    #[serde(default)] cursor_at:Option<u64>,
    // Durable constant-size high-water marks: consumed command dates cannot
    // exceed the local admission time, even if the wall clock later regresses.
    #[serde(default)] consumed_through:u64,
    #[serde(default)] replay_through:u64,
}
impl Stored{
    fn validate(&self)->Result<()>{
        if self.schema!=1 || !telegram::valid_token(&self.token)
            || self.chats.is_empty() || self.chats.len()>MAX_CHATS
            || !self.chats.iter().all(|id|telegram::valid_chat(*id))
            || self.chats.windows(2).any(|w|w[0]>=w[1])
            || self.cursor.is_some_and(|id|!telegram::valid_update(id))
            || (self.cursor.is_none() && (self.cursor_at.is_some() || self.consumed_through!=0))
            || self.audit.len()>MAX_AUDIT{
            return Err("TELEGRAM_VAULT_INVALID");
        }
        Ok(())
    }
    fn add(&mut self,now:u64,kind:Kind,outcome:Outcome){
        if self.audit.len()==MAX_AUDIT{self.audit.pop_front();}
        self.audit.push_back(Audit{unix_seconds:now,kind,outcome});
    }
    fn configure(previous:Option<Self>,token:String,mut chats:Vec<i64>)->Result<Self>{
        chats.sort_unstable();
        let mut value=match previous{
            Some(mut old)=>{
                // Preserve replay protection across token rotation. This
                // vault is bound to ONE bot ID; swapping bots needs a new
                // separately authorized private settings generation.
                if old.token.split(':').next()!=token.split(':').next(){
                    return Err("TELEGRAM_BOT_ID_CHANGED");
                }
                old.token=token;old.chats=chats;old
            }
            None=>Self{schema:1,token,chats,cursor:None,audit:VecDeque::new(),not_before:0,
                cursor_at:None,consumed_through:0,replay_through:0},
        };
        value.validate()?;
        value.audit.shrink_to_fit();
        Ok(value)
    }
}
fn parse_chats(raw:&str)->Result<Vec<i64>>{
    if raw.is_empty()||raw.len()>256{return Err("TELEGRAM_ALLOWLIST_INVALID");}
    let mut ids=Vec::new();
    for part in raw.split(','){
        let value=part.trim();
        if value.is_empty() || !value.bytes().all(|b|b.is_ascii_digit()){
            return Err("TELEGRAM_ALLOWLIST_INVALID");
        }
        let id=value.parse::<i64>().map_err(|_|"TELEGRAM_ALLOWLIST_INVALID")?;
        if !telegram::valid_chat(id) || id.to_string()!=value || ids.contains(&id)
            || ids.len()==MAX_CHATS{return Err("TELEGRAM_ALLOWLIST_INVALID");}
        ids.push(id);
    }
    Ok(ids)
}

trait Journal:Send{
    fn load(&mut self)->Result<Option<Stored>>;
    fn revision(&self)->Option<String>;
    fn check(&self)->Result<()>;
    fn commit(&mut self,record:&Stored)->Result<()>;
}
trait Vault:Send+Sync{
    fn peek(&self)->Result<Option<(String,Stored)>>;
    fn lock(&self)->Result<Box<dyn Journal>>;
}
trait Transport:Send+Sync{
    fn poll(&self,token:&str,after:Option<u64>,limit:usize)->std::result::Result<Vec<Update>,Failure>;
    fn reply(&self,token:&str,chat:i64,reply:Reply)->std::result::Result<(),Failure>;
}
/// Not an arbitrary native or MCP dispatcher. Only the owning generation
/// can enumerate native target choices or request an exact reduction.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Reduced{Paused,StopRequested,Refused,Unconfirmed}
pub(crate) trait Reduction:Send+Sync{
    fn active(&self)->bool;
    fn emergency_stop(&self)->bool;
    fn targets(&self)->Vec<(Target,String)>;
    fn reduce(&self,target:&Target)->Reduced;
}

fn select_targets(raw:&str,choices:&[Target])->Result<Vec<Target>>{
    if raw.len()>512{return Err("TELEGRAM_TARGET_SELECTION_INVALID");}
    if raw.is_empty(){return Ok(Vec::new());}
    let mut selected=Vec::new();
    for part in raw.split(';'){
        let target=Target::parse(part.trim()).ok_or("TELEGRAM_TARGET_SELECTION_INVALID")?;
        if selected.len()==MAX_TARGETS || selected.contains(&target) || !choices.contains(&target){
            return Err("TELEGRAM_TARGET_SELECTION_REFUSED");
        }
        selected.push(target);
    }
    Ok(selected)
}

#[cfg(windows)]
mod windows{
    use super::*;
    use agent_bridge_lifecycle::{self as life,private_store};
    use sha2::{Digest,Sha256};
    use std::path::PathBuf;
    #[derive(Clone)]
    pub(super) struct PrivateVault{settings:PathBuf,binding:String}
    impl PrivateVault{
        pub(super) fn open(settings:&Path)->Result<Self>{
            private_store::verify_private_dir(settings).map_err(|_|"TELEGRAM_VAULT_UNAVAILABLE")?;
            let identity=crate::gemini::scope_directory(settings).map_err(|_|"TELEGRAM_VAULT_UNAVAILABLE")?;
            let binding=crate::capability_manifest::canonical_digest(&identity).map_err(|_|"TELEGRAM_VAULT_UNAVAILABLE")?;
            Ok(Self{settings:settings.to_owned(),binding})
        }
        fn current(&self)->Result<()>{
            if Self::open(&self.settings)?.binding!=self.binding{return Err("TELEGRAM_VAULT_CHANGED");}
            Ok(())
        }
        fn bytes(&self)->Result<Option<Vec<u8>>>{
            self.current()?;
            let bytes=match life::read_operator_setting(&self.settings,VAULT_FILE){
                Ok(bytes)=>Some(bytes),
                Err(life::LifecycleError::Io(e)) if e.kind()==std::io::ErrorKind::NotFound=>None,
                Err(_)=>return Err("TELEGRAM_VAULT_FAILED"),
            };
            self.current()?;
            Ok(bytes)
        }
        fn hash(bytes:&[u8])->String{hex::encode(Sha256::digest(bytes))}
        fn decode(&self,bytes:&[u8])->Result<Stored>{
            let mut clear=telegram::open_state(&self.binding,bytes).map_err(|_|"TELEGRAM_VAULT_FAILED")?;
            let result=serde_json::from_slice::<Stored>(&clear);
            clear.fill(0);
            let record=result.map_err(|_|"TELEGRAM_VAULT_INVALID")?;
            record.validate()?;
            Ok(record)
        }
    }
    struct PrivateJournal{
        vault:PrivateVault,_lock:private_store::FileLock,revision:Option<String>,
    }
    impl Journal for PrivateJournal{
        fn load(&mut self)->Result<Option<Stored>>{
            let result=self.vault.peek()?;
            self.revision=result.as_ref().map(|(revision,_)|revision.clone());
            Ok(result.map(|(_,record)|record))
        }
        fn revision(&self)->Option<String>{self.revision.clone()}
        fn check(&self)->Result<()>{
            if self.vault.bytes()?.as_deref().map(PrivateVault::hash)!=self.revision{
                return Err("TELEGRAM_VAULT_CHANGED");
            }
            Ok(())
        }
        fn commit(&mut self,record:&Stored)->Result<()>{
            record.validate()?;
            self.check()?;
            let mut clear=serde_json::to_vec(record).map_err(|_|"TELEGRAM_VAULT_FAILED")?;
            let cipher=telegram::seal_state(&self.vault.binding,&clear);
            clear.fill(0);
            let cipher=cipher.map_err(|_|"TELEGRAM_VAULT_FAILED")?;
            life::write_telegram_ciphertext(&self.vault.settings,&cipher).map_err(|_|"TELEGRAM_VAULT_FAILED")?;
            if self.vault.bytes()?.as_deref()!=Some(cipher.as_slice()){
                return Err("TELEGRAM_VAULT_CHANGED");
            }
            self.revision=Some(PrivateVault::hash(&cipher));
            Ok(())
        }
    }
    impl Vault for PrivateVault{
        fn peek(&self)->Result<Option<(String,Stored)>>{
            self.bytes()?.map(|bytes|Ok((Self::hash(&bytes),self.decode(&bytes)?))).transpose()
        }
        fn lock(&self)->Result<Box<dyn Journal>>{
            self.current()?;
            let guard=private_store::lock_exclusive(&self.settings.join("telegram-control.lock"),true)
                .map_err(|_|"TELEGRAM_VAULT_BUSY")?.ok_or("TELEGRAM_VAULT_BUSY")?;
            self.current()?;
            Ok(Box::new(PrivateJournal{vault:self.clone(),_lock:guard,revision:None}))
        }
    }
    pub(super) struct Https;
    impl Transport for Https{
        fn poll(&self,token:&str,after:Option<u64>,limit:usize)->std::result::Result<Vec<Update>,Failure>{telegram::poll(token,after,limit)}
        fn reply(&self,token:&str,chat:i64,reply:Reply)->std::result::Result<(),Failure>{telegram::send(token,chat,reply)}
    }
}

#[derive(Deserialize)]
#[serde(tag="action",deny_unknown_fields)]
pub(crate) enum Action{
    #[serde(rename="telegram_enable")]
    Enable{token:String,chat_ids:String,consent:bool,#[serde(default)] targets:String},
    #[serde(rename="telegram_enable_saved")]
    EnableSaved{revision:String,consent:bool,#[serde(default)] targets:String},
    #[serde(rename="telegram_disable")]
    Disable,
}

#[derive(Default)]
struct Visible{
    enabled:bool,saved:bool,revision:Option<String>,audit:VecDeque<Audit>,
    last:&'static str,delay:u64,
    selected:Vec<Target>,
}
impl Visible{
    fn committed(&mut self,journal:&dyn Journal,record:&Stored){
        self.saved=true;
        self.revision=journal.revision();
        self.audit=record.audit.clone();
    }
    fn json(&self)->Value{
        json!({"available":true,"enabled":self.enabled,"saved":self.saved,
            "saved_revision":self.revision,"last":self.last,"cooldown_seconds":self.delay,
            "consent_scope":"runtime_session",
            "agent_manager_available":self.selected.iter().any(|t|matches!(t,Target::Agent(_)|Target::Loop(_))),
            "available_commands":["/status","/emergency_stop"],
            "selected_targets":if self.enabled{self.selected.iter().map(Target::command).collect::<Vec<_>>()}else{Vec::new()},
            "unavailable_commands":["/pause","/stop"],"audit":self.audit})
    }
}
struct Worker{cancel:Arc<AtomicBool>,join:JoinHandle<()>}
pub(crate) struct Controller{
    vault:Arc<dyn Vault>,transport:Arc<dyn Transport>,reduction:Arc<dyn Reduction>,
    effects:OperationAdmission,worker:Mutex<Option<Worker>>,visible:Arc<Mutex<Visible>>,
}
impl fmt::Debug for Controller{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("TelegramController(redacted)")}
}
impl Controller{
    pub(crate) fn open(settings:&Path,effects:OperationAdmission,reduction:Arc<dyn Reduction>)->Option<Arc<Self>>{
        #[cfg(windows)]
        {Some(Self::new(Arc::new(windows::PrivateVault::open(settings).ok()?),Arc::new(windows::Https),reduction,effects))}
        #[cfg(not(windows))]
        {let _=(settings,effects,reduction);None}
    }
    fn new(vault:Arc<dyn Vault>,transport:Arc<dyn Transport>,reduction:Arc<dyn Reduction>,effects:OperationAdmission)->Arc<Self>{
        Arc::new(Self{vault,transport,reduction,effects,worker:Mutex::new(None),visible:Arc::new(Mutex::new(Visible::default()))})
    }
    pub(crate) fn unavailable()->Value{json!({"available":false,"enabled":false,"agent_manager_available":false,"reason":"TELEGRAM_NATIVE_RUNTIME_OR_VAULT_UNAVAILABLE"})}
    pub(crate) fn status(&self)->Result<Value>{
        // Never block status behind the network or a pending Disable join.
        if let Ok(worker)=self.worker.try_lock(){
            if worker.as_ref().is_none_or(|w|w.join.is_finished()){
                let saved=self.vault.peek();
                let mut view=self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?;
                view.enabled=false;
                match saved{
                    Ok(Some((revision,record)))=>{view.saved=true;view.revision=Some(revision);view.audit=record.audit;}
                    Ok(None)=>{view.saved=false;view.revision=None;view.audit.clear();}
                    Err(_)=>{view.saved=false;view.revision=None;view.audit.clear();view.last="vault_unavailable";}
                }
            }
        }
        let mut view=self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?.json();
        // This view is native-only. Choices are bounded identifiers, never
        // mission content, paths, credentials or Telegram replies.
        if view["enabled"]!=true && self.effects.is_open() && self.reduction.active(){
            view["target_choices"]=json!(self.reduction.targets().iter().take(MAX_CHOICES)
                .map(|(target,label)|json!({"command":target.command(),"label":label})).collect::<Vec<_>>());
        }
        Ok(view)
    }
    fn stop_worker(worker:&mut Option<Worker>)->Result<()>{
        if let Some(w)=worker.take(){
            w.cancel.store(true,Ordering::Release);
            if w.join.join().is_err(){return Err("TELEGRAM_WORKER_FAILED");}
        }
        Ok(())
    }
    pub(crate) fn action(&self,action:Action)->Result<Value>{
        // No vault lock, read, write or network admission without consent.
        if matches!(&action,Action::Enable{consent:false,..}|Action::EnableSaved{consent:false,..}){
            return Err("TELEGRAM_CONSENT_REQUIRED");
        }
        let mut owner=self.worker.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?;
        if matches!(&action,Action::Disable){
            Self::stop_worker(&mut owner)?;
            let mut view=self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?;
            view.enabled=false;view.selected.clear();view.last="disabled";view.delay=0;
            return Ok(view.json());
        }
        if owner.as_ref().is_some_and(|w|!w.join.is_finished()){
            return Err("TELEGRAM_DISABLE_BEFORE_RECONFIGURE");
        }
        Self::stop_worker(&mut owner)?;
        // Session permit is retained by the worker until its bounded network
        // request and final audit write have actually ended. Runtime cleanup
        // cannot race an abandoned polling thread.
        let permit=self.effects.begin().map_err(|_|"TELEGRAM_ADMISSION_CLOSED")?;
        let raw=match &action{
            Action::Enable{targets,..}|Action::EnableSaved{targets,..}=>targets,
            Action::Disable=>unreachable!(),
        };
        if !self.reduction.active(){return Err("TELEGRAM_ADMISSION_CLOSED");}
        let choices=self.reduction.targets().into_iter().take(MAX_CHOICES).map(|(target,_)|target).collect::<Vec<_>>();
        let selected=select_targets(raw,&choices)?;
        let mut journal=self.vault.lock()?;
        let previous=journal.load()?;
        let record=match action{
            Action::Enable{token,chat_ids,consent,..}=>{
                if !consent{return Err("TELEGRAM_CONSENT_REQUIRED");}
                Stored::configure(previous,token,parse_chats(&chat_ids)?)?
            }
            Action::EnableSaved{revision,consent,..}=>{
                if !consent{return Err("TELEGRAM_CONSENT_REQUIRED");}
                if journal.revision().as_deref()!=Some(revision.as_str()){return Err("TELEGRAM_VAULT_CHANGED");}
                previous.ok_or("TELEGRAM_DESTINATION_MISSING")?
            }
            Action::Disable=>unreachable!(),
        };
        // On every enable, fresh local consent cuts off queued historical
        // commands. Keep durable cursor age and replay protection on restart.
        let enabled_at=unix_now()?;
        journal.commit(&record)?;
        let cancel=Arc::new(AtomicBool::new(false));
        {
            let mut view=self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?;
            view.committed(journal.as_ref(),&record);view.enabled=true;view.last="enabled";view.delay=0;
            view.selected=selected.clone();
        }
        let mut work=Loop{
            journal,record,enabled_at,transport:self.transport.clone(),reduction:self.reduction.clone(),
            effects:self.effects.clone(),cancel:cancel.clone(),visible:self.visible.clone(),
            pace:Pace::default(),selected,_permit:permit,
        };
        let visible=self.visible.clone();
        let join=thread::Builder::new().name("ab-telegram-poll".into()).spawn(move||{
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||work.run()));
            let mut view=visible.lock().unwrap_or_else(|e|e.into_inner());
            view.enabled=false;view.selected.clear();view.delay=0;
            if result.is_err(){view.last="worker_failed";}
        });
        match join{
            Ok(join)=>*owner=Some(Worker{cancel,join}),
            Err(_)=>{
                let mut view=self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?;
                view.enabled=false;view.selected.clear();view.last="worker_unavailable";
                return Err("TELEGRAM_WORKER_UNAVAILABLE");
            }
        }
        Ok(self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?.json())
    }
}
impl Drop for Controller{
    fn drop(&mut self){
        let worker=self.worker.get_mut().unwrap_or_else(|e|e.into_inner());
        let _=Self::stop_worker(worker);
    }
}

fn unix_now()->Result<u64>{
    Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"TELEGRAM_CLOCK_UNAVAILABLE")?.as_secs())
}
#[derive(Default)]
struct Pace{failures:u8,next_reply:Option<Instant>,poll_limit:Option<usize>}
impl Pace{
    fn backoff(&mut self,failure:Failure)->Option<Duration>{
        self.failures=self.failures.saturating_add(1);
        let base=(3u64<<self.failures.min(8)).min(MAX_BACKOFF);
        let seconds=match failure{Failure::RateLimited(n)=>n.max(base),_=>base};
        // A server limit beyond our bounded lifetime isn't shortened.
        (seconds<=MAX_BACKOFF).then(||Duration::from_secs(seconds))
    }
    fn reply_allowed(&mut self,now:Instant)->bool{
        if self.next_reply.is_some_and(|next|now<next){return false;}
        self.next_reply=now.checked_add(Duration::from_secs(MIN_REPLY_SECONDS));true
    }
}
enum Step{Continue(Duration),Stop}
struct Loop{
    journal:Box<dyn Journal>,record:Stored,enabled_at:u64,
    transport:Arc<dyn Transport>,reduction:Arc<dyn Reduction>,effects:OperationAdmission,
    cancel:Arc<AtomicBool>,visible:Arc<Mutex<Visible>>,pace:Pace,selected:Vec<Target>,_permit:OperationPermit,
}
impl Loop{
    fn allowed(&self)->bool{!self.cancel.load(Ordering::Acquire)&&self.effects.is_open()}
    fn commit(&mut self)->Result<()>{
        self.journal.commit(&self.record)?;
        self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?.committed(self.journal.as_ref(),&self.record);
        Ok(())
    }
    fn audit(&mut self,now:u64,kind:Kind,outcome:Outcome)->Result<()>{
        self.record.add(now,kind,outcome);
        self.commit()
    }
    fn rebase_cursor(&mut self,now:u64)->Result<()>{
        if self.record.cursor.is_none(){return Ok(());}
        if self.record.cursor_at.is_some_and(|at|now>=at && now>=self.record.consumed_through && now-at<CURSOR_MAX_AGE){return Ok(());}
        // An old schema-1 record has no reliable age. Use an unoffset poll
        // without treating historical commands as new: retain the local
        // consent cutoff and the maximum surviving audit timestamp.
        let through=self.record.cursor_at.unwrap_or_else(||self.record.audit.iter()
            .map(|a|a.unix_seconds).max().unwrap_or(0).max(self.enabled_at));
        self.record.replay_through=self.record.replay_through.max(self.record.consumed_through).max(through);
        self.record.cursor=None;
        self.record.cursor_at=None;
        self.record.consumed_through=0;
        // Persist the replay floor and cleared offset atomically, before I/O.
        self.commit()
    }
    fn fresh(&self,date:Option<u64>,now:u64)->bool{
        date.is_some_and(|date|date>self.enabled_at && date>self.record.replay_through
            && date<=now && now-date<=FRESH_SECONDS)
    }
    fn failure(&mut self,now:u64,kind:Kind,failure:Failure,reply:bool)->Result<Step>{
        let outcome=match (reply,failure){
            (true,Failure::RateLimited(_))=>Outcome::ReplyRateLimited,
            (true,_)=>Outcome::ReplyFailed,
            (false,Failure::RateLimited(_))=>Outcome::RateLimited,
            (false,Failure::InvalidReply)=>Outcome::InvalidBatch,
            _=>Outcome::PollFailed,
        };
        let delay=self.pace.backoff(failure);
        let seconds=match failure{
            Failure::RateLimited(n)=>n.max(delay.map_or(MAX_BACKOFF,|d|d.as_secs())),
            _=>delay.map_or(MAX_BACKOFF,|d|d.as_secs()),
        };
        // Persist the server quota deadline across Disable/re-enable and
        // runtime restart. Overflow refuses further requests indefinitely.
        self.record.not_before=self.record.not_before.max(now.saturating_add(seconds));
        self.audit(now,kind,outcome)?;
        let mut view=self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?;
        view.last=if delay.is_none(){"quota_requires_reenable"}else{"backoff"};
        Ok(delay.map_or(Step::Stop,Step::Continue))
    }
    #[cfg(test)]
    fn step(&mut self,now:u64,monotonic:Instant)->Result<Step>{
        self.step_with_clock(||Ok((now,monotonic)))
    }
    fn step_with_clock(&mut self,clock:impl Fn()->Result<(u64,Instant)>)->Result<Step>{
        let mut limit=self.pace.poll_limit.unwrap_or(MAX_UPDATES);
        let (batch,polled_at)=loop{
            if !self.allowed(){return Ok(Step::Stop);}
            self.journal.check()?;
            let (now,_)=clock()?;
            if now<self.record.not_before{
                let seconds=self.record.not_before-now;
                return Ok(if seconds>MAX_BACKOFF{Step::Stop}else{Step::Continue(Duration::from_secs(seconds))});
            }
            self.rebase_cursor(now)?;
            if !self.allowed(){return Ok(Step::Stop);}
            match self.transport.poll(&self.record.token,self.record.cursor,limit){
                Ok(batch)=>break (batch,now),
                Err(Failure::ResponseTooLarge) if limit>1=>{
                    // Bounded retries without advancing the cursor; never
                    // acknowledge an incomplete response. Keep the smaller limit until
                    // the queue drains. A singleton has its own bounded cap.
                    limit=(limit/2).max(1);
                    self.pace.poll_limit=Some(limit);
                }
                Err(failure)=>return self.failure(clock()?.0,Kind::Poll,failure,false),
            }
        };
        if !self.allowed(){return Ok(Step::Stop);}
        let (now,_)=clock()?;
        if batch.len()>limit || batch.iter().any(|u|!telegram::valid_update(u.id))
            || batch.windows(2).any(|w|w[0].id>=w[1].id){
            return self.failure(now,Kind::Poll,Failure::InvalidReply,false);
        }
        self.pace.failures=0;
        if batch.is_empty(){self.pace.poll_limit=None;}
        let mut reply_backoff=None;
        for update in batch{
            if !self.allowed(){return Ok(Step::Stop);}
            let (now,_)=clock()?;
            if self.record.cursor.is_some_and(|last|update.id<=last){
                self.audit(now,Kind::Unknown,Outcome::Replay)?;continue;
            }
            self.record.cursor=Some(update.id);
            self.record.cursor_at=Some(polled_at);
            self.record.consumed_through=self.record.consumed_through.max(now).max(polled_at);
            let Some(chat)=update.chat.filter(|id|self.record.chats.binary_search(id).is_ok())else{
                self.audit(now,Kind::Unknown,Outcome::UnknownChat)?;continue;
            };
            let kind=Kind::from(&update.command);
            // Explicit local consent is NOT authorization to replay queued
            // commands. Require original message date after enable, not in
            // the future and within the fixed freshness window.
            if !self.fresh(update.date,now){
                self.audit(now,kind,Outcome::Stale)?;continue;
            }
            if update.command==Command::EmergencyStop{
                // Emergency bypasses ordinary reply quotas, but never
                // bypasses consent, the allowlist, freshness or durable
                // admission. At-most-once even if shutdown is interrupted.
                self.audit(now,kind,Outcome::Admitted)?;
                self.journal.check()?;
                if !self.allowed(){
                    self.audit(now,kind,Outcome::Cancelled)?;return Ok(Step::Stop);
                }
                let current=clock()?.0;
                if !self.fresh(update.date,current){
                    self.audit(current,kind,Outcome::Stale)?;continue;
                }
                let requested=self.reduction.emergency_stop();
                self.audit(now,kind,if requested{Outcome::ShutdownRequested}else{Outcome::ShutdownUnavailable})?;
                self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?.last=
                    if requested{"shutdown_requested"}else{"shutdown_unavailable"};
                // No post-shutdown network send. Cleanup remains the native
                // owner's responsibility and is not claimed by Telegram.
                return Ok(Step::Stop);
            }
            // Once a send fails, only the already-received emergency path
            // above may still act. Persist consumption of ordinary commands
            // without executing them or sending anything during backoff.
            if reply_backoff.is_some() || now<self.record.not_before || !self.pace.reply_allowed(clock()?.1){
                self.audit(now,kind,Outcome::RateLimited)?;continue;
            }
            let (outcome,reply)=match update.command{
                Command::Status=>(Outcome::Status,if self.reduction.active(){Reply::Active}else{Reply::Stopping}),
                Command::Pause|Command::Stop=>(Outcome::Denied,Reply::Denied),
                Command::Target(target)=>{
                    if !self.selected.contains(&target){
                        (Outcome::Denied,Reply::Denied)
                    }else{
                        // Commit the consumed cursor and admission BEFORE
                        // any native reduction. No lost reply is replayed.
                        self.audit(now,kind,Outcome::Admitted)?;
                        self.journal.check()?;
                        if !self.allowed(){
                            self.audit(now,kind,Outcome::Cancelled)?;return Ok(Step::Stop);
                        }
                        let current=clock()?.0;
                        if !self.fresh(update.date,current){
                            (Outcome::Stale,Reply::Denied)
                        }else{
                            let Ok(_reduction)=self.effects.begin()else{
                                self.audit(now,kind,Outcome::Cancelled)?;return Ok(Step::Stop);
                            };
                            match self.reduction.reduce(&target){
                                Reduced::Paused=>(Outcome::Paused,Reply::Paused),
                                Reduced::StopRequested=>(Outcome::StopRequested,Reply::StopRequested),
                                Reduced::Refused=>(Outcome::Denied,Reply::Denied),
                                Reduced::Unconfirmed=>(Outcome::ReductionUnconfirmed,Reply::ReductionUnconfirmed),
                            }
                        }
                    }
                }
                Command::Denied=>(Outcome::Denied,Reply::Denied),
                Command::EmergencyStop=>unreachable!(),
            };
            // Persist the cursor before replying. Lost delivery is never
            // retried as a new command. Replies cannot contain project data.
            self.audit(now,kind,outcome)?;
            self.journal.check()?;
            if !self.allowed(){self.audit(now,kind,Outcome::Cancelled)?;return Ok(Step::Stop);}
            // A slow native reduction must not shorten the reply interval.
            let (send_at,monotonic)=clock()?;
            if send_at<self.record.not_before{
                self.audit(send_at,kind,Outcome::RateLimited)?;continue;
            }
            self.pace.next_reply=monotonic.checked_add(Duration::from_secs(MIN_REPLY_SECONDS));
            if let Err(failure)=self.transport.reply(&self.record.token,chat,reply){
                reply_backoff=Some(self.failure(clock()?.0,kind,failure,true)?);
            }
        }
        if let Some(step)=reply_backoff{return Ok(step);}
        self.visible.lock().map_err(|_|"TELEGRAM_STATE_UNAVAILABLE")?.last="polled";
        Ok(Step::Continue(Duration::from_secs(MIN_POLL_SECONDS)))
    }
    fn run(&mut self){
        loop{
            if !self.allowed(){break;}
            let result=self.step_with_clock(||Ok((unix_now()?,Instant::now())));
            let delay=match result{
                Ok(Step::Continue(delay))=>delay,
                Ok(Step::Stop)=>break,
                Err(_)=>{self.visible.lock().unwrap_or_else(|e|e.into_inner()).last="vault_or_state_failed";break;}
            };
            let end=Instant::now()+delay;
            while self.allowed()&&Instant::now()<end{
                let remaining=end.saturating_duration_since(Instant::now());
                self.visible.lock().unwrap_or_else(|e|e.into_inner()).delay=remaining.as_secs();
                thread::sleep(remaining.min(Duration::from_millis(200)));
            }
            self.visible.lock().unwrap_or_else(|e|e.into_inner()).delay=0;
        }
    }
}

#[cfg(test)]
#[path="telegram_tests.rs"]
mod tests;
