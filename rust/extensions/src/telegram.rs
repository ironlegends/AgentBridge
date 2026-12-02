//! Outbound-only Telegram Bot API transport. The token is never formatted into
//! an error, log, Debug value or status. No configurable host, proxy, redirect,
//! webhook, listener, arbitrary reply or remote command execution.
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fmt, io::Read, time::Duration};

pub const MAX_UPDATES:usize=10;
const MAX_BODY:u64=64*1024;
// A singleton can contain more metadata than an ordinary batch budget.
// Never infer an update ID or command from a truncated response.
const MAX_SINGLE_BODY:u64=1024*1024;
const MAX_ID:u64=(1u64<<52)-1;
const MAX_COMMAND_TEXT_BYTES:usize=128;

pub fn valid_token(token:&str)->bool{
    let Some((id,secret))=token.split_once(':') else{return false;};
    (1..=16).contains(&id.len()) && id.bytes().all(|b|b.is_ascii_digit()) &&
        id.parse::<u64>().is_ok_and(|n|n>0) &&
        (20..=128).contains(&secret.len()) &&
        secret.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'))
}
pub fn valid_chat(id:i64)->bool{id>0 && (id as u64)<=MAX_ID}
pub fn valid_update(id:u64)->bool{id>0 && id<=MAX_ID}

/// Typed reductions only. Never retain unparsed Telegram message text.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub enum Target{Schedule(String),Agent(String),Loop(String)}
impl Target{
    pub fn parse(raw:&str)->Option<Self>{
        let schedule=|id:&str|!id.is_empty()&&id.len()<=64
            && !id.to_ascii_lowercase().contains("ctx_")
            && id.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'));
        let run=|id:&str|id.len()==32&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
        if let Some(id)=raw.strip_prefix("/pause schedule ").filter(|id|schedule(id)){
            Some(Self::Schedule(id.into()))
        }else if let Some(id)=raw.strip_prefix("/stop agent ").filter(|id|run(id)){
            Some(Self::Agent(id.into()))
        }else if let Some(id)=raw.strip_prefix("/stop loop ").filter(|id|run(id)){
            Some(Self::Loop(id.into()))
        }else{None}
    }
    pub fn command(&self)->String{match self{
        Self::Schedule(id)=>format!("/pause schedule {id}"),
        Self::Agent(id)=>format!("/stop agent {id}"),
        Self::Loop(id)=>format!("/stop loop {id}"),
    }}
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Command{Status,Pause,Stop,Target(Target),EmergencyStop,Denied}
#[derive(Clone)]
pub struct Update{
    pub id:u64,
    // Only an original message in a private chat with the same non-bot
    // sender ID can acquire this field. Untrusted content is discarded.
    pub chat:Option<i64>,
    pub date:Option<u64>,
    pub command:Command,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Reply{Active,Stopping,ManagerUnavailable,Denied,Paused,StopRequested,ReductionUnconfirmed}
impl Reply{
    fn text(self)->&'static str{match self{
        Self::Active=>"Agent Bridge: workstation active.",
        Self::Stopping=>"Agent Bridge: workstation stopping. Cleanup is not yet confirmed.",
        Self::ManagerUnavailable=>"Agent Bridge: agent/loop control unavailable in this runtime.",
        Self::Denied=>"Agent Bridge: command refused.",
        Self::Paused=>"Agent Bridge: selected schedule paused.",
        Self::StopRequested=>"Agent Bridge: selected stop requested. Cleanup is not yet confirmed.",
        Self::ReductionUnconfirmed=>"Agent Bridge: reduction unconfirmed. Check the native panel.",
    }}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Failure{Failed,RateLimited(u64),InvalidReply,ResponseTooLarge}

#[derive(Deserialize)]
struct RetryAfterEnvelope{parameters:Option<Parameters>}
#[derive(Deserialize)]
struct Parameters{retry_after:Option<u64>}
#[derive(Deserialize)]
struct SendEnvelope{ok:bool,result:Option<IgnoredAny>}

fn read_bounded(mut reader:impl Read,max_bytes:usize)->std::io::Result<(Vec<u8>,bool)>{
    let mut out=Vec::new();
    let mut buf=[0u8;4096];
    let result=(||{
        loop{
            let remaining=max_bytes.saturating_sub(out.len());
            let want=buf.len().min(remaining+1);
            match reader.read(&mut buf[..want]){
                Ok(0)=>return Ok(false),
                Ok(n)=>{
                    if out.len()+n>max_bytes{return Ok(true);}
                    if out.capacity()<out.len()+n{
                        let next_cap=(out.len()+n).checked_next_power_of_two().unwrap_or(max_bytes).min(max_bytes);
                        out.reserve_exact(next_cap-out.len());
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                Err(e)=>return Err(e),
            }
        }
    })();
    buf.fill(0);
    match result{
        Ok(false)=>Ok((out,false)),
        Ok(true)=>{out.fill(0);Ok((Vec::new(),true))}
        Err(e)=>{out.fill(0);Err(e)}
    }
}

fn classify_command(text:&str)->Command{
    if text.len()>MAX_COMMAND_TEXT_BYTES{return Command::Denied;}
    match text{
        "/status"=>Command::Status,
        "/pause"=>Command::Pause,
        "/stop"=>Command::Stop,
        "/emergency_stop"=>Command::EmergencyStop,
        _=>Target::parse(text).map_or(Command::Denied,Command::Target),
    }
}

fn drain_seq<'de,A:SeqAccess<'de>>(mut seq:A)->Result<(),A::Error>{
    while seq.next_element::<IgnoredAny>()?.is_some(){}
    Ok(())
}
fn drain_map<'de,A:MapAccess<'de>>(mut map:A)->Result<(),A::Error>{
    while map.next_entry::<IgnoredAny,IgnoredAny>()?.is_some(){}
    Ok(())
}

macro_rules! field_enum{
    ($name:ident,$label:literal,{$($pat:pat=>$variant:ident),+ $(,)?})=>{
        enum $name{$($variant,)+ Other}
        impl<'de> Deserialize<'de> for $name{
            fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{
                struct FieldVisitor;
                impl<'de> Visitor<'de> for FieldVisitor{
                    type Value=$name;
                    fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str($label)}
                    fn visit_str<E:de::Error>(self,v:&str)->Result<$name,E>{
                        Ok(match v{$($pat=>$name::$variant,)+ _=>$name::Other})
                    }
                    fn visit_string<E:de::Error>(self,v:String)->Result<$name,E>{self.visit_str(&v)}
                }
                d.deserialize_identifier(FieldVisitor)
            }
        }
    };
}

field_enum!(EnvelopeField,"envelope field",{"ok"=>Ok,"result"=>Result});

struct MaybeUpdatesSeed{limit:usize}
impl<'de> DeserializeSeed<'de> for MaybeUpdatesSeed{
    type Value=Option<Vec<Update>>;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct OptVisitor{limit:usize}
        impl<'de> Visitor<'de> for OptVisitor{
            type Value=Option<Vec<Update>>;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("optional updates array")}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_seq<A:SeqAccess<'de>>(self,mut seq:A)->Result<Self::Value,A::Error>{
                let mut out=Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.limit));
                let mut previous=0u64;
                while let Some(update)=seq.next_element_seed(UpdateSeed)?{
                    if out.len()>=self.limit{return Err(de::Error::custom("update limit exceeded"));}
                    if update.id<=previous{return Err(de::Error::custom("non-monotonic update_id"));}
                    previous=update.id;
                    out.push(update);
                }
                Ok(Some(out))
            }
        }
        d.deserialize_any(OptVisitor{limit:self.limit})
    }
}

field_enum!(UpdateField,"update field",{"update_id"=>UpdateId,"message"=>Message});

struct UpdateSeed;
impl<'de> DeserializeSeed<'de> for UpdateSeed{
    type Value=Update;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct UpdateVisitor;
        impl<'de> Visitor<'de> for UpdateVisitor{
            type Value=Update;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("update object")}
            fn visit_map<A:MapAccess<'de>>(self,mut map:A)->Result<Update,A::Error>{
                let mut id:Option<u64>=None;
                let mut msg:Option<ProjectedMessage>=None;
                let mut saw_message=false;
                let mut has_other=false;
                while let Some(key)=map.next_key::<UpdateField>()?{
                    match key{
                        UpdateField::UpdateId=>{
                            if id.is_some(){return Err(de::Error::duplicate_field("update_id"));}
                            let value=map.next_value::<u64>()?;
                            if !valid_update(value){return Err(de::Error::custom("invalid update_id"));}
                            id=Some(value);
                        }
                        UpdateField::Message=>{
                            if saw_message{
                                has_other=true;
                                map.next_value::<IgnoredAny>()?;
                            }else{
                                saw_message=true;
                                msg=map.next_value_seed(MaybeMessageSeed)?;
                            }
                        }
                        UpdateField::Other=>{
                            has_other=true;
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                let id=id.ok_or_else(||de::Error::missing_field("update_id"))?;
                if has_other{
                    return Ok(Update{id,chat:None,date:None,command:Command::Denied});
                }
                Ok(match msg{
                    Some(m)=>Update{id,chat:Some(m.chat_id),date:Some(m.date),command:m.command},
                    None=>Update{id,chat:None,date:None,command:Command::Denied},
                })
            }
        }
        d.deserialize_map(UpdateVisitor)
    }
}

struct ProjectedMessage{chat_id:i64,date:u64,command:Command}
field_enum!(MessageField,"message field",{
    "from"=>From,
    "chat"=>Chat,
    "date"=>Date,
    "text"=>Text,
    "forward_origin"|"forward_from"|"forward_from_chat"
    |"forward_sender_name"|"forward_date"|"is_automatic_forward"
    |"via_bot"|"sender_chat"|"business_connection_id"|"is_from_offline"=>Disallowed,
});

struct MaybeMessageSeed;
impl<'de> DeserializeSeed<'de> for MaybeMessageSeed{
    type Value=Option<ProjectedMessage>;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct MsgVisitor;
        impl<'de> Visitor<'de> for MsgVisitor{
            type Value=Option<ProjectedMessage>;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("optional message")}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_bool<E:de::Error>(self,_:bool)->Result<Self::Value,E>{Ok(None)}
            fn visit_i64<E:de::Error>(self,_:i64)->Result<Self::Value,E>{Ok(None)}
            fn visit_u64<E:de::Error>(self,_:u64)->Result<Self::Value,E>{Ok(None)}
            fn visit_f64<E:de::Error>(self,_:f64)->Result<Self::Value,E>{Ok(None)}
            fn visit_str<E:de::Error>(self,_:&str)->Result<Self::Value,E>{Ok(None)}
            fn visit_seq<A:SeqAccess<'de>>(self,seq:A)->Result<Self::Value,A::Error>{drain_seq(seq)?;Ok(None)}
            fn visit_map<A:MapAccess<'de>>(self,mut map:A)->Result<Self::Value,A::Error>{
                let mut from:Option<Option<ParsedSender>>=None;
                let mut chat:Option<Option<ParsedChat>>=None;
                let mut date:Option<Option<u64>>=None;
                let mut text:Option<Option<Command>>=None;
                let mut disallowed=false;
                let mut invalid=false;
                while let Some(key)=map.next_key::<MessageField>()?{
                    match key{
                        MessageField::From=>{
                            if from.is_some(){invalid=true;map.next_value::<IgnoredAny>()?;}
                            else{from=Some(map.next_value_seed(MaybeSenderSeed)?);}
                        }
                        MessageField::Chat=>{
                            if chat.is_some(){invalid=true;map.next_value::<IgnoredAny>()?;}
                            else{chat=Some(map.next_value_seed(MaybeChatSeed)?);}
                        }
                        MessageField::Date=>{
                            if date.is_some(){invalid=true;map.next_value::<IgnoredAny>()?;}
                            else{date=Some(map.next_value_seed(MaybeU64Seed)?);}
                        }
                        MessageField::Text=>{
                            if text.is_some(){invalid=true;map.next_value::<IgnoredAny>()?;}
                            else{text=Some(map.next_value_seed(MaybeCommandSeed)?);}
                        }
                        MessageField::Disallowed=>{
                            disallowed=true;
                            map.next_value::<IgnoredAny>()?;
                        }
                        MessageField::Other=>{
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                if disallowed||invalid{return Ok(None);}
                let Some(Some(chat))=chat else{return Ok(None);};
                let Some(Some(date))=date else{return Ok(None);};
                let Some(Some(from))=from else{return Ok(None);};
                let command=match text{
                    Some(Some(cmd))=>cmd,
                    Some(None)=>return Ok(None),
                    None=>Command::Denied,
                };
                if chat.is_private && valid_chat(chat.id) && !from.is_bot && from.id==chat.id{
                    Ok(Some(ProjectedMessage{chat_id:chat.id,date,command}))
                }else{
                    Ok(None)
                }
            }
        }
        d.deserialize_any(MsgVisitor)
    }
}

struct ParsedSender{id:i64,is_bot:bool}
field_enum!(SenderField,"sender field",{"id"=>Id,"is_bot"=>IsBot});
struct MaybeSenderSeed;
impl<'de> DeserializeSeed<'de> for MaybeSenderSeed{
    type Value=Option<ParsedSender>;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct SenderVisitor;
        impl<'de> Visitor<'de> for SenderVisitor{
            type Value=Option<ParsedSender>;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("optional sender")}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_bool<E:de::Error>(self,_:bool)->Result<Self::Value,E>{Ok(None)}
            fn visit_i64<E:de::Error>(self,_:i64)->Result<Self::Value,E>{Ok(None)}
            fn visit_u64<E:de::Error>(self,_:u64)->Result<Self::Value,E>{Ok(None)}
            fn visit_f64<E:de::Error>(self,_:f64)->Result<Self::Value,E>{Ok(None)}
            fn visit_str<E:de::Error>(self,_:&str)->Result<Self::Value,E>{Ok(None)}
            fn visit_seq<A:SeqAccess<'de>>(self,seq:A)->Result<Self::Value,A::Error>{drain_seq(seq)?;Ok(None)}
            fn visit_map<A:MapAccess<'de>>(self,mut map:A)->Result<Self::Value,A::Error>{
                let mut id:Option<Option<i64>>=None;
                let mut is_bot:Option<Option<bool>>=None;
                let mut invalid=false;
                while let Some(key)=map.next_key::<SenderField>()?{
                    match key{
                        SenderField::Id=>{
                            if id.is_some(){invalid=true;map.next_value::<IgnoredAny>()?;}
                            else{id=Some(map.next_value_seed(MaybeI64Seed)?);}
                        }
                        SenderField::IsBot=>{
                            if is_bot.is_some(){invalid=true;map.next_value::<IgnoredAny>()?;}
                            else{is_bot=Some(map.next_value_seed(MaybeBoolSeed)?);}
                        }
                        SenderField::Other=>{map.next_value::<IgnoredAny>()?;}
                    }
                }
                if invalid{return Ok(None);}
                match (id.flatten(),is_bot.flatten()){
                    (Some(id),Some(is_bot))=>Ok(Some(ParsedSender{id,is_bot})),
                    _=>Ok(None),
                }
            }
        }
        d.deserialize_any(SenderVisitor)
    }
}

struct ParsedChat{id:i64,is_private:bool}
field_enum!(ChatField,"chat field",{"id"=>Id,"type"=>Kind});
struct MaybeChatSeed;
impl<'de> DeserializeSeed<'de> for MaybeChatSeed{
    type Value=Option<ParsedChat>;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct ChatVisitor;
        impl<'de> Visitor<'de> for ChatVisitor{
            type Value=Option<ParsedChat>;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("chat object")}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_bool<E:de::Error>(self,_:bool)->Result<Self::Value,E>{Ok(None)}
            fn visit_i64<E:de::Error>(self,_:i64)->Result<Self::Value,E>{Ok(None)}
            fn visit_u64<E:de::Error>(self,_:u64)->Result<Self::Value,E>{Ok(None)}
            fn visit_f64<E:de::Error>(self,_:f64)->Result<Self::Value,E>{Ok(None)}
            fn visit_str<E:de::Error>(self,_:&str)->Result<Self::Value,E>{Ok(None)}
            fn visit_seq<A:SeqAccess<'de>>(self,seq:A)->Result<Self::Value,A::Error>{drain_seq(seq)?;Ok(None)}
            fn visit_map<A:MapAccess<'de>>(self,mut map:A)->Result<Self::Value,A::Error>{
                let mut id:Option<Option<i64>>=None;
                let mut is_private:Option<Option<bool>>=None;
                let mut invalid=false;
                while let Some(key)=map.next_key::<ChatField>()?{
                    match key{
                        ChatField::Id=>{
                            if id.is_some(){invalid=true;map.next_value::<IgnoredAny>()?;}
                            else{id=Some(map.next_value_seed(MaybeI64Seed)?);}
                        }
                        ChatField::Kind=>{
                            if is_private.is_some(){invalid=true;map.next_value::<IgnoredAny>()?;}
                            else{is_private=Some(map.next_value_seed(MaybeIsPrivateSeed)?);}
                        }
                        ChatField::Other=>{map.next_value::<IgnoredAny>()?;}
                    }
                }
                if invalid{return Ok(None);}
                match (id.flatten(),is_private.flatten()){
                    (Some(id),Some(is_private))=>Ok(Some(ParsedChat{id,is_private})),
                    _=>Ok(None),
                }
            }
        }
        d.deserialize_any(ChatVisitor)
    }
}

struct MaybeI64Seed;
impl<'de> DeserializeSeed<'de> for MaybeI64Seed{
    type Value=Option<i64>;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V{
            type Value=Option<i64>;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("i64")}
            fn visit_i64<E:de::Error>(self,v:i64)->Result<Self::Value,E>{Ok(Some(v))}
            fn visit_u64<E:de::Error>(self,v:u64)->Result<Self::Value,E>{Ok(i64::try_from(v).ok())}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_bool<E:de::Error>(self,_:bool)->Result<Self::Value,E>{Ok(None)}
            fn visit_f64<E:de::Error>(self,_:f64)->Result<Self::Value,E>{Ok(None)}
            fn visit_str<E:de::Error>(self,_:&str)->Result<Self::Value,E>{Ok(None)}
            fn visit_seq<A:SeqAccess<'de>>(self,seq:A)->Result<Self::Value,A::Error>{drain_seq(seq)?;Ok(None)}
            fn visit_map<A:MapAccess<'de>>(self,map:A)->Result<Self::Value,A::Error>{drain_map(map)?;Ok(None)}
        }
        d.deserialize_any(V)
    }
}

struct MaybeU64Seed;
impl<'de> DeserializeSeed<'de> for MaybeU64Seed{
    type Value=Option<u64>;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V{
            type Value=Option<u64>;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("u64")}
            fn visit_u64<E:de::Error>(self,v:u64)->Result<Self::Value,E>{Ok(Some(v))}
            fn visit_i64<E:de::Error>(self,v:i64)->Result<Self::Value,E>{Ok(u64::try_from(v).ok())}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_bool<E:de::Error>(self,_:bool)->Result<Self::Value,E>{Ok(None)}
            fn visit_f64<E:de::Error>(self,_:f64)->Result<Self::Value,E>{Ok(None)}
            fn visit_str<E:de::Error>(self,_:&str)->Result<Self::Value,E>{Ok(None)}
            fn visit_seq<A:SeqAccess<'de>>(self,seq:A)->Result<Self::Value,A::Error>{drain_seq(seq)?;Ok(None)}
            fn visit_map<A:MapAccess<'de>>(self,map:A)->Result<Self::Value,A::Error>{drain_map(map)?;Ok(None)}
        }
        d.deserialize_any(V)
    }
}

struct MaybeBoolSeed;
impl<'de> DeserializeSeed<'de> for MaybeBoolSeed{
    type Value=Option<bool>;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V{
            type Value=Option<bool>;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("bool")}
            fn visit_bool<E:de::Error>(self,v:bool)->Result<Self::Value,E>{Ok(Some(v))}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_i64<E:de::Error>(self,_:i64)->Result<Self::Value,E>{Ok(None)}
            fn visit_u64<E:de::Error>(self,_:u64)->Result<Self::Value,E>{Ok(None)}
            fn visit_f64<E:de::Error>(self,_:f64)->Result<Self::Value,E>{Ok(None)}
            fn visit_str<E:de::Error>(self,_:&str)->Result<Self::Value,E>{Ok(None)}
            fn visit_seq<A:SeqAccess<'de>>(self,seq:A)->Result<Self::Value,A::Error>{drain_seq(seq)?;Ok(None)}
            fn visit_map<A:MapAccess<'de>>(self,map:A)->Result<Self::Value,A::Error>{drain_map(map)?;Ok(None)}
        }
        d.deserialize_any(V)
    }
}

struct MaybeIsPrivateSeed;
impl<'de> DeserializeSeed<'de> for MaybeIsPrivateSeed{
    type Value=Option<bool>;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V{
            type Value=Option<bool>;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("chat type")}
            fn visit_str<E:de::Error>(self,v:&str)->Result<Self::Value,E>{Ok(Some(v=="private"))}
            fn visit_string<E:de::Error>(self,v:String)->Result<Self::Value,E>{self.visit_str(&v)}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{Ok(None)}
            fn visit_bool<E:de::Error>(self,_:bool)->Result<Self::Value,E>{Ok(None)}
            fn visit_i64<E:de::Error>(self,_:i64)->Result<Self::Value,E>{Ok(None)}
            fn visit_u64<E:de::Error>(self,_:u64)->Result<Self::Value,E>{Ok(None)}
            fn visit_f64<E:de::Error>(self,_:f64)->Result<Self::Value,E>{Ok(None)}
            fn visit_seq<A:SeqAccess<'de>>(self,seq:A)->Result<Self::Value,A::Error>{drain_seq(seq)?;Ok(None)}
            fn visit_map<A:MapAccess<'de>>(self,map:A)->Result<Self::Value,A::Error>{drain_map(map)?;Ok(None)}
        }
        d.deserialize_any(V)
    }
}

struct MaybeCommandSeed;
impl<'de> DeserializeSeed<'de> for MaybeCommandSeed{
    type Value=Option<Command>;
    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V{
            type Value=Option<Command>;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("optional command text")}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(Some(Command::Denied))}
            fn visit_none<E:de::Error>(self)->Result<Self::Value,E>{Ok(Some(Command::Denied))}
            fn visit_str<E:de::Error>(self,v:&str)->Result<Self::Value,E>{Ok(Some(classify_command(v)))}
            fn visit_string<E:de::Error>(self,v:String)->Result<Self::Value,E>{self.visit_str(&v)}
            fn visit_bool<E:de::Error>(self,_:bool)->Result<Self::Value,E>{Ok(None)}
            fn visit_i64<E:de::Error>(self,_:i64)->Result<Self::Value,E>{Ok(None)}
            fn visit_u64<E:de::Error>(self,_:u64)->Result<Self::Value,E>{Ok(None)}
            fn visit_f64<E:de::Error>(self,_:f64)->Result<Self::Value,E>{Ok(None)}
            fn visit_seq<A:SeqAccess<'de>>(self,seq:A)->Result<Self::Value,A::Error>{drain_seq(seq)?;Ok(None)}
            fn visit_map<A:MapAccess<'de>>(self,map:A)->Result<Self::Value,A::Error>{drain_map(map)?;Ok(None)}
        }
        d.deserialize_any(V)
    }
}

fn parse_updates_response(bytes:&[u8],limit:usize)->Result<Vec<Update>,Failure>{
    if limit==0 || limit>MAX_UPDATES{return Err(Failure::InvalidReply);}
    struct EnvelopeSeed{limit:usize}
    enum ParsedEnvelope{Ok(Vec<Update>),Failed,Invalid}
    impl<'de> DeserializeSeed<'de> for EnvelopeSeed{
        type Value=ParsedEnvelope;
        fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
            struct EnvVisitor{limit:usize}
            impl<'de> Visitor<'de> for EnvVisitor{
                type Value=ParsedEnvelope;
                fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("telegram envelope")}
                fn visit_map<A:MapAccess<'de>>(self,mut map:A)->Result<Self::Value,A::Error>{
                    let mut ok:Option<bool>=None;
                    let mut result:Option<Option<Vec<Update>>>=None;
                    while let Some(key)=map.next_key::<EnvelopeField>()?{
                        match key{
                            EnvelopeField::Ok=>{
                                if ok.is_some(){return Err(de::Error::duplicate_field("ok"));}
                                ok=Some(map.next_value::<bool>()?);
                            }
                            EnvelopeField::Result=>{
                                if result.is_some(){return Err(de::Error::duplicate_field("result"));}
                                if ok==Some(false){
                                    map.next_value::<IgnoredAny>()?;
                                    result=Some(None);
                                }else{
                                    result=Some(map.next_value_seed(MaybeUpdatesSeed{limit:self.limit})?);
                                }
                            }
                            EnvelopeField::Other=>{map.next_value::<IgnoredAny>()?;}
                        }
                    }
                    match ok{
                        Some(false)=>Ok(ParsedEnvelope::Failed),
                        Some(true)=>Ok(match result.flatten(){
                            Some(updates)=>ParsedEnvelope::Ok(updates),
                            None=>ParsedEnvelope::Invalid,
                        }),
                        None=>Ok(ParsedEnvelope::Invalid),
                    }
                }
            }
            d.deserialize_map(EnvVisitor{limit:self.limit})
        }
    }
    let mut de=serde_json::Deserializer::from_slice(bytes);
    let parsed=EnvelopeSeed{limit}.deserialize(&mut de).map_err(|_|Failure::InvalidReply)?;
    de.end().map_err(|_|Failure::InvalidReply)?;
    match parsed{
        ParsedEnvelope::Ok(updates)=>Ok(updates),
        ParsedEnvelope::Failed=>Err(Failure::Failed),
        ParsedEnvelope::Invalid=>Err(Failure::InvalidReply),
    }
}

fn parse_send_response(bytes:&[u8])->Result<(),Failure>{
    let envelope:SendEnvelope=serde_json::from_slice(bytes).map_err(|_|Failure::InvalidReply)?;
    if !envelope.ok{return Err(Failure::Failed);}
    envelope.result.map(|_|()).ok_or(Failure::InvalidReply)
}

/// Requests are constrained to two fixed Bot API methods. Only a validated
/// token enters the private URL; all response and transport errors are mapped
/// to closed categories. No URL or upstream error text is ever returned.
fn request_bytes(token:&str,method:&str,body:Value,max_bytes:usize)->Result<Vec<u8>,Failure>{
    if !valid_token(token) || !matches!(method,"getUpdates"|"sendMessage"){
        return Err(Failure::Failed);
    }
    let tls=crate::transport::https_tls().map_err(|_|Failure::Failed)?;
    let client=reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none()).retry(reqwest::retry::never())
        .no_proxy().tls_backend_preconfigured(tls)
        .connect_timeout(Duration::from_secs(3)).timeout(Duration::from_secs(8))
        .build().map_err(|_|Failure::Failed)?;
    let url=format!("https://api.telegram.org/bot{token}/{method}");
    let response=client.post(url).json(&body).send().map_err(|_|Failure::Failed)?;
    let status=response.status();
    let header=response.headers().get("Retry-After").and_then(|value|value.to_str().ok())
        .and_then(|value|value.parse::<u64>().ok());
    let read=read_bounded(response,max_bytes);
    if status.as_u16()==429{
        let body=match read{
            Ok((mut bytes,false)) if !bytes.is_empty()=>{
                let retry=serde_json::from_slice::<RetryAfterEnvelope>(&bytes)
                    .ok().and_then(|e|e.parameters).and_then(|p|p.retry_after);
                bytes.fill(0);
                retry
            }
            Ok((mut bytes,_))=>{bytes.fill(0);None}
            Err(_)=>None,
        };
        // Never shorten the server's quota deadline. An excessively long
        // delay disables the session in the owner instead of retrying early.
        return Err(Failure::RateLimited(header.into_iter().chain(body).max().unwrap_or(60)));
    }
    let (mut bytes,too_large)=read.map_err(|_|Failure::Failed)?;
    if !status.is_success(){bytes.fill(0);return Err(Failure::Failed);}
    if too_large{return Err(Failure::ResponseTooLarge);}
    Ok(bytes)
}
fn poll_body_limit(limit:usize)->usize{
    if limit==1{MAX_SINGLE_BODY as usize}else{MAX_BODY as usize}
}
pub fn poll(token:&str,after:Option<u64>,limit:usize)->Result<Vec<Update>,Failure>{
    if limit==0 || limit>MAX_UPDATES || after.is_some_and(|id|!valid_update(id)){
        return Err(Failure::InvalidReply);
    }
    let offset=after.map_or(0,|id|id+1);
    let mut bytes=request_bytes(token,"getUpdates",json!({
        "offset":offset,"limit":limit,"timeout":0,"allowed_updates":["message"]
    }),poll_body_limit(limit))?;
    let parsed=parse_updates_response(&bytes,limit);
    bytes.fill(0);
    parsed
}
pub fn send(token:&str,chat:i64,reply:Reply)->Result<(),Failure>{
    if !valid_chat(chat){return Err(Failure::Failed);}
    let mut bytes=request_bytes(token,"sendMessage",json!({
        "chat_id":chat,"text":reply.text(),"disable_notification":true
    }),MAX_BODY as usize)?;
    let parsed=parse_send_response(&bytes);
    bytes.fill(0);
    parsed
}

// Uses Windows DPAPI with a dedicated telegram-control-v1 domain and the
// qualified settings directory identity. Bytes are never admitted to the OAuth token store.
#[cfg(windows)]
pub fn seal_state(binding:&str,plaintext:&[u8])->crate::Result<Vec<u8>>{
    if plaintext.is_empty()||plaintext.len()>12*1024{return Err(crate::error("TELEGRAM_VAULT_SIZE"));}
    crate::oauth::protect_telegram_secret(binding,plaintext)
        .map_err(|_|crate::error("TELEGRAM_VAULT_FAILED"))
}
#[cfg(windows)]
pub fn open_state(binding:&str,ciphertext:&[u8])->crate::Result<Vec<u8>>{
    if ciphertext.is_empty()||ciphertext.len()>16*1024{return Err(crate::error("TELEGRAM_VAULT_SIZE"));}
    crate::oauth::unprotect_telegram_secret(binding,ciphertext)
        .map_err(|_|crate::error("TELEGRAM_VAULT_FAILED"))
}

#[cfg(test)]
mod tests{
    use super::*;
    fn project_updates(result:Value)->Result<Vec<Update>,Failure>{
        let bytes=serde_json::to_vec(&json!({"ok":true,"result":result})).unwrap();
        parse_updates_response(&bytes,MAX_UPDATES)
    }
    fn msg(id:u64,chat:i64,text:&str)->Value{
        json!({"update_id":id,"message":{"from":{"id":chat,"is_bot":false},"chat":{"id":chat,"type":"private"},"date":123,"text":text}})
    }
    #[test]
    fn only_exact_original_private_commands_are_projected(){
        let a=msg(1,17,"/status");
        let mut b=msg(2,17,"/emergency_stop");b["message"]["forward_origin"]=json!({});
        let mut c=msg(3,17,"/stop");c["message"]["chat"]["type"]=json!("group");
        let mut d=msg(4,17,"/pause");d["message"]["from"]["id"]=json!(18);
        let e=msg(5,17,"/start");let f=msg(6,17,"/approve secret-fixture");
        let mut g=msg(7,17,"/emergency_stop");g["message"]["from"]["is_bot"]=json!(true);
        let h=json!({"update_id":8,"edited_message":a["message"]});
        let batch=project_updates(json!([a,b,c,d,e,f,g,h])).unwrap();
        assert_eq!(batch[0].command,Command::Status);
        for i in [1,2,3,6,7]{assert!(batch[i].chat.is_none());}
        for i in [4,5]{assert_eq!(batch[i].chat,Some(17));assert_eq!(batch[i].command,Command::Denied);}
        assert!(project_updates(json!([msg(3,17,"/status"),msg(2,17,"/stop")])).is_err());
        assert!(project_updates(json!([msg(3,17,"/status"),msg(3,17,"/stop")])).is_err());
        assert!(project_updates(json!([{"message":{}}])).is_err());
        assert!(project_updates(json!(vec![msg(1,17,"/status");MAX_UPDATES+1])).is_err());
    }
    #[test]
    fn targeted_commands_project_only_exact_bounded_identifiers(){
        let id="a".repeat(32);
        for (raw,target) in [
            ("/pause schedule repo-hygiene".to_owned(),Target::Schedule("repo-hygiene".into())),
            (format!("/stop agent {id}"),Target::Agent(id.clone())),
            (format!("/stop loop {id}"),Target::Loop(id.clone())),
        ]{
            assert_eq!(Target::parse(&raw),Some(target.clone()));
            assert_eq!(target.command(),raw);
            assert_eq!(project_updates(json!([msg(1,17,&raw)])).unwrap()[0].command,Command::Target(target));
        }
        for raw in ["/pause schedule all /stop".into(),"/pause schedule ../secret".into(),
            "/pause schedule ctx_secret".into(),"/pause schedule ".into(),
            "/stop agent 123".into(),format!("/stop agent {id} extra"),
            format!("/stop loop {}",id.to_uppercase()),format!("/stop loop {id}\n"),
            format!("/stop@bot agent {id}"),format!("/start agent {id}")] {
            assert!(Target::parse(&raw).is_none());
            assert_eq!(project_updates(json!([msg(1,17,&raw)])).unwrap()[0].command,Command::Denied);
        }
    }
    #[test]
    fn credential_and_reply_contract_is_bounded(){
        assert!(valid_token("123:abcdefghijklmnopqrst_123"));
        for token in ["","token","0:abcdefghijklmnopqrst","123:../../secret","123:abc?redirect=bad","1:abcdefghijklmnopqrst\n"]{
            assert!(!valid_token(token));
        }
        assert!(!valid_chat(-17));assert!(!valid_chat(0));assert!(!valid_chat(i64::MAX));
        for reply in [Reply::Active,Reply::Stopping,Reply::ManagerUnavailable,Reply::Denied,Reply::Paused,Reply::StopRequested,Reply::ReductionUnconfirmed]{
            assert!(reply.text().len()<128 && reply.text().is_ascii());
        }
    }
    #[cfg(windows)]
    #[test]
    fn telegram_dpapi_is_separate_and_contains_no_fixture_plaintext(){
        let secret=b"synthetic-telegram-fixture";
        let cipher=seal_state("fixture-directory",secret).unwrap();
        assert!(!cipher.windows(secret.len()).any(|w|w==secret));
        assert_eq!(open_state("fixture-directory",&cipher).unwrap(),secret);
        assert!(open_state("other-directory",&cipher).is_err());
        assert!(crate::oauth::unprotect_mission_handle("fixture-directory",&cipher).is_err());
    }
    #[test]
    fn read_bounded_stops_at_max_body_without_unbounded_reads(){
        struct CountingReader{remaining:usize,read_bytes:usize}
        impl Read for CountingReader{
            fn read(&mut self,buf:&mut [u8])->std::io::Result<usize>{
                let n=buf.len().min(self.remaining);
                buf[..n].fill(b'a');
                self.remaining-=n;
                self.read_bytes+=n;
                Ok(n)
            }
        }
        for max in [MAX_BODY as usize,MAX_SINGLE_BODY as usize]{
            let mut exact=CountingReader{remaining:max,read_bytes:0};
            let (bytes,too_large)=read_bounded(&mut exact,max).unwrap();
            assert!(!too_large);
            assert_eq!(bytes.len(),max);
            assert!(bytes.capacity()<=max);
            assert_eq!(exact.read_bytes,max);

            let mut oversized=CountingReader{remaining:10*1024*1024,read_bytes:0};
            let (bytes,too_large)=read_bounded(&mut oversized,max).unwrap();
            assert!(too_large);
            assert!(bytes.is_empty());
            assert_eq!(oversized.read_bytes,max+1);
        }
    }
    #[test]
    fn singleton_budget_preserves_complete_command_projection(){
        let mut row=msg(17,42,"/emergency_stop");
        row["message"]["fixture_metadata"]=json!("x".repeat(MAX_BODY as usize));
        let bytes=serde_json::to_vec(&json!({"ok":true,"result":[row]})).unwrap();
        let (discarded,too_large)=read_bounded(bytes.as_slice(),poll_body_limit(2)).unwrap();
        assert!(too_large && discarded.is_empty());
        let (mut single,too_large)=read_bounded(bytes.as_slice(),poll_body_limit(1)).unwrap();
        assert!(!too_large);
        let batch=parse_updates_response(&single,1).unwrap();
        single.fill(0);
        assert_eq!(batch.len(),1);
        assert_eq!(batch[0].id,17);
        assert_eq!(batch[0].chat,Some(42));
        assert_eq!(batch[0].date,Some(123));
        assert_eq!(batch[0].command,Command::EmergencyStop);
    }
    #[test]
    fn streaming_parser_enforces_limit_and_discards_oversized_or_malformed_fields(){
        let two=serde_json::to_vec(&json!({"ok":true,"result":[msg(1,17,"/status"),msg(2,17,"/emergency_stop")]})).unwrap();
        assert_eq!(parse_updates_response(&two,2).unwrap().len(),2);
        assert_eq!(parse_updates_response(&two,1).err(),Some(Failure::InvalidReply));
        assert_eq!(parse_updates_response(&two,0).err(),Some(Failure::InvalidReply));
        assert_eq!(parse_updates_response(&two,MAX_UPDATES+1).err(),Some(Failure::InvalidReply));

        let err_env=serde_json::to_vec(&json!({"ok":false,"error_code":401,"description":"unauthorized"})).unwrap();
        assert_eq!(parse_updates_response(&err_env,MAX_UPDATES).err(),Some(Failure::Failed));
        let missing_res=serde_json::to_vec(&json!({"ok":true})).unwrap();
        assert_eq!(parse_updates_response(&missing_res,MAX_UPDATES).err(),Some(Failure::InvalidReply));

        let long_text="x".repeat(4096);
        let mut big_msg=msg(10,17,&long_text);
        big_msg["message"]["entities"]=json!([{"offset":0,"length":4096,"type":"bot_command","nested":{"a":[1,2,3]}}]);
        let malformed_msg=json!({"update_id":11,"message":{"chat":"not-an-object","date":"bad","from":123,"text":456}});
        let mut fwd=msg(12,17,"/emergency_stop");
        fwd["message"]["forward_origin"]=json!({"type":"user","nested":{"deep":[true,false]}});
        let bytes=serde_json::to_vec(&json!({"ok":true,"result":[big_msg,malformed_msg,fwd]})).unwrap();
        assert!(bytes.len()<MAX_BODY as usize);
        let parsed=parse_updates_response(&bytes,MAX_UPDATES).unwrap();
        assert_eq!(parsed.len(),3);
        assert_eq!(parsed[0].chat,Some(17));
        assert_eq!(parsed[0].command,Command::Denied);
        assert_eq!(parsed[1].id,11);
        assert!(parsed[1].chat.is_none());
        assert_eq!(parsed[2].id,12);
        assert!(parsed[2].chat.is_none());

        let send_ok=serde_json::to_vec(&json!({"ok":true,"result":{"message_id":1}})).unwrap();
        assert!(parse_send_response(&send_ok).is_ok());
        let send_fail=serde_json::to_vec(&json!({"ok":false,"description":"bad"})).unwrap();
        assert_eq!(parse_send_response(&send_fail),Err(Failure::Failed));
        let send_missing=serde_json::to_vec(&json!({"ok":true})).unwrap();
        assert_eq!(parse_send_response(&send_missing),Err(Failure::InvalidReply));
    }
}
