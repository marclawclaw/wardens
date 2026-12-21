//! `lockbox`: an example application that keeps its keys with Wardens. It is not part of Wardens: it asks for secrets as
//! any program can, reads their records, and raises their events under rules of its own. Its messages and records, and
//! its rules, are in the `lockbox` crate.
//!
//! A message that is refused panics: the transaction fails and changes nothing.
use lee_core::{
    account::{AccountId, Actor},
    program::{PdaSeed, ReceiveInput, Response, StateReply, SyncMessage},
};
use lockbox::{context, Boxes, Command, LockBox};
use wardens_core::message::{root_key, seed, Instruction, Message};
use wardens_core::program::{Action, Actions, Caller, Request, Secret, State};
use wardens_core::store::key;

lee_core::actor_entrypoint!(raw handle_message);

fn handle_message(input: &ReceiveInput) -> Response {
    let program = input.receiver.program_account_id;
    let set_up = !input.pre_state.is_empty();
    let mut boxes: Boxes = if set_up { borsh::from_slice(&input.pre_state).expect("boxes") } else { Boxes::default() };
    let wardens = AccountId::new(boxes.wardens);
    if set_up && input.from.is_some_and(|from| from.program_account_id == wardens) {
        let reply: StateReply = borsh::from_slice(&input.message).expect("lockbox: a reply from Wardens");
        learn(&mut boxes, program, &reply);
        return keep(&boxes);
    }
    assert!(input.from.is_none(), "lockbox: commands come from transactions");
    let signed = |account: [u8; 32]| input.grants.contains(&Actor::new(AccountId::new(account), program));
    let command: Command = borsh::from_slice(&input.message).expect("lockbox: a command");
    let (instruction, call) = match command {
        Command::Setup { wardens, referee } => {
            assert!(!set_up, "lockbox: set up already");
            return keep(&Boxes { wardens, referee, ..Boxes::default() });
        }
        Command::Open { owner, recipient, value, payer, capacities, secret, call } => {
            assert!(set_up && signed(owner), "lockbox: the owner signs");
            let number = boxes.boxes.len() as u32;
            let actions = Actions::of(&Action::ALL);
            // The program raises the events itself: it is the requester, and names no other raiser.
            let request =
                Request { actions, raiser: None, recipient, value, context: context(number), payer, capacities };
            boxes.boxes.push(LockBox { owner, recipient, secret, key: None, due: false, over: false });
            (Instruction::RequestSecret(request), call)
        }
        Command::Learn { number } => {
            let found = boxes.boxes.get(number as usize).expect("lockbox: no such box");
            let record = key::<Secret>(&found.secret);
            let at = Actor::new(AccountId::for_public_pda(&wardens, &PdaSeed::new(seed(&record))), wardens);
            boxes.reading = Some(number);
            return keep(&boxes).send(SyncMessage::new(at, &Message::Read));
        }
        Command::Due { number } => {
            assert!(signed(boxes.referee), "lockbox: the referee signs");
            open_box(&mut boxes, number).due = true;
            return keep(&boxes);
        }
        Command::Release { number, payer, call } => {
            let found = open_box(&mut boxes, number);
            assert!(found.due, "lockbox: not due");
            found.over = true;
            (raise(found, Action::Release, None, payer), call)
        }
        Command::Hand { number, to, payer, call } => {
            assert!(signed(boxes.referee), "lockbox: the referee signs");
            let found = open_box(&mut boxes, number);
            found.over = true;
            (raise(found, Action::ReleaseToNamed, Some(to), payer), call)
        }
        Command::Tag { number, point, payer, call } => {
            let found = open_box(&mut boxes, number);
            assert!(signed(found.owner), "lockbox: the owner signs");
            (raise(found, Action::Derive, Some(point), payer), call)
        }
        Command::Cancel { number, payer, call } => {
            let found = open_box(&mut boxes, number);
            assert!(signed(found.owner), "lockbox: the owner signs");
            assert!(!found.due, "lockbox: due");
            found.over = true;
            (raise(found, Action::Retire, None, payer), call)
        }
    };
    let root = Actor::new(AccountId::for_public_pda(&wardens, &PdaSeed::new(seed(&root_key()))), wardens);
    let caller = Caller::Program(*program.value());
    let message = Message::Execute { caller, now: call.now, instruction, claims: call.claims };
    // Whoever pays signed for it, and the program passes that on: nothing that is signed for the lockbox.
    let lent = input.grants.iter().copied().filter(|grant| grant.program_account_id != program);
    keep(&boxes).send(SyncMessage::new(root, &message).with_grants(lent))
}

fn keep(boxes: &Boxes) -> Response {
    Response::set_state(borsh::to_vec(boxes).expect("boxes"))
}

fn open_box(boxes: &mut Boxes, number: u32) -> &mut LockBox {
    let found = boxes.boxes.get_mut(number as usize).expect("lockbox: no such box");
    assert!(!found.over && found.key.is_some(), "lockbox: not open");
    found
}

fn raise(found: &LockBox, action: Action, point: Option<[u8; 32]>, payer: [u8; 32]) -> Instruction {
    Instruction::RaiseEvent { secret: found.secret, action, point, payer }
}

/// What Wardens hold of the box being read: its key, once the secret is made. It must be the box's own secret.
fn learn(boxes: &mut Boxes, program: AccountId, reply: &StateReply) {
    let number = boxes.reading.take().expect("lockbox: a reply to no read");
    let found = &mut boxes.boxes[number as usize];
    let secret: Secret = borsh::from_slice(&reply.state).expect("lockbox: the box's secret is on Wardens");
    assert!(secret.requester == Caller::Program(*program.value()), "lockbox: another's secret");
    assert!(secret.context == context(number), "lockbox: another box's secret");
    if let State::Active { key, .. } = secret.state {
        found.key = Some(key);
    }
}
