-------------------------------- MODULE Log --------------------------------
(* The membership log (trust/log): validators resolving one tree of records
   from an anchor by fork choice, under an epoch floor, compacting to a
   checkpoint.

   Attacker (docs/02-threat-model.md): the log-transport attacker, who
   delivers any record to any validator in any order, or not at all; a
   compromised admin, below quorum, and an evicted one, whose keys
   (Compromised) sign anything on any record they are admins at, a key that
   was a quorum alone and is removed among them; and a member
   that has devices compact early (residual weakness 14), which Compact
   allows whenever trust/log does unless CompactPolicy is juistd's. Admins
   sign on the head their device holds, so concurrent changes fork the log.

   Abstractions: one vote per holder; the keys in PairedKeys are one person's,
   who votes once as many of them signed as the state needs, PairNeeded at
   genesis, every other key its own holder. A record's content order
   (SigHash) is its srank, drawn when it is written; copies of one content
   share it and differ in hrank, their hash order. A record names its
   subject, and its state after it is its parent's with it applied, which a
   checkpoint states. Every member is an admin device, which a vouching
   threshold counts; an identity rotates only to one of Spares, which no
   admission names; a disable record reveals a break-glass secret anyone may
   hold; the schema goes from 0 to 1, by an upgrade or, where Kinds has
   them, by a cut-over that every admin key signs, which only the validators
   in NewBuild read. The kinds that change no membership or authority are left out.
   Resolution follows resolve.go, forkchoice.go and orphans.go step for step:
   the names say which function each operator stands for. *)
EXTENDS Naturals, FiniteSets, Sequences, TLC

CONSTANTS
  Keys,           \* admin keys
  PairedKeys,     \* the keys of the one holder with several
  PairNeeded,     \* how many of them must sign for its vote
  Nodes,          \* members
  Validators,     \* devices resolving the log
  Compromised,    \* admin keys the attacker holds
  GenesisAdmins,
  GenesisQuorum,
  GenesisNodes,
  MaxRecords,
  Kinds,          \* the kinds admins write
  CopiesWritten,  \* whether admins make copies; the attacker always may
  CompactPolicy,  \* "none", "any" (Authority.Compact's own guard) or "heard" (juistd's)
  AuthorTakesIn,  \* whether the author's device takes its record in as it writes it
  Spares,         \* the members an identity rotates to
  NewBuild        \* the validators that read schema 1

ASSUME /\ Compromised \subseteq Keys /\ GenesisAdmins \subseteq Keys /\ GenesisNodes \subseteq Nodes
       /\ PairedKeys \subseteq Keys /\ PairNeeded \in 1..2
       /\ CompactPolicy \in {"none", "any", "heard"}
       /\ Spares \subseteq Nodes /\ GenesisNodes \cap Spares = {} /\ NewBuild \subseteq Validators
       /\ ~({"SchemaUpgrade", "CutOver"} \subseteq Kinds)

VARIABLES
  rec,       \* the records written: rec[i] for i in 1..Len(rec); 0 is genesis
  store,     \* v -> the records v holds, its anchor among them
  anchor,    \* v -> the record v resolves from: genesis or a checkpoint
  floor,     \* v -> the epoch floor
  sfloor,    \* v -> the schema floor
  rollback,  \* v -> whether v resolved below its floor
  res,       \* v -> its resolution of what it holds, kept as it changes
  owed,      \* <<v, i>>: v wrote record i and takes it in next; <<>> for none
  beacon     \* v -> u -> the head and anchor u's last hello told v

vars == <<rec, store, anchor, floor, sfloor, rollback, res, owed, beacon>>

State0 == [admins |-> GenesisAdmins, quorum |-> GenesisQuorum, nodes |-> GenesisNodes, epoch |-> 0,
           need |-> PairNeeded, vouchers |-> 1, schema |-> 0]

NoProbe == [ok |-> FALSE, s |-> State0]

StateAt(i) == IF i = 0 THEN State0 ELSE rec[i].after

Ids == 1..Len(rec)

(* types.CountVotes: a holder's keys vote together, once. *)
HolderOf(k) == IF k \in PairedKeys THEN "pair" ELSE k
Holders == {HolderOf(k) : k \in Keys}
NeededOf(s, h) == IF h = "pair" THEN s.need ELSE 1
Votes(s, S) == Cardinality({h \in Holders : Cardinality({k \in S \cap s.admins : HolderOf(k) = h}) >= NeededOf(s, h)})
Achievable(s) == Votes(s, s.admins)

(* Kinds that carry an epoch record bump the epoch (types/aum.go, kindFields). *)
Bumps(k) == k \in {"AddNode", "RemoveNode", "EpochBump", "RotateIdentity", "CutOver"}

(* apply.go: what each kind needs of the state it applies to. *)
Applies(s, r) ==
  CASE r.kind = "AddNode"        -> r.subj \notin s.nodes
    [] r.kind = "RemoveNode"     -> r.subj \in s.nodes
    [] r.kind = "AddAdmin"       -> r.subj \notin s.admins
    [] r.kind = "RemoveAdmin"    -> r.subj \in s.admins /\ Achievable([s EXCEPT !.admins = @ \ {r.subj}]) >= s.quorum
    [] r.kind = "SetQuorum"      -> r.q >= 1 /\ r.q <= Achievable(s)
    [] r.kind = "SetHolder"      -> PairedKeys \cap s.admins # {} /\ Achievable([s EXCEPT !.need = r.q]) >= s.quorum
    [] r.kind = "SetVouchers"    -> r.q <= Cardinality(s.nodes)
    [] r.kind = "RotateIdentity" -> r.subj \in s.nodes /\ r.to \notin s.nodes
    [] r.kind = "SchemaUpgrade"  -> r.q > s.schema
    [] r.kind = "CutOver"        -> s.schema = 0
    [] r.kind = "EpochBump"      -> TRUE
    [] r.kind = "Checkpoint"     -> TRUE

(* verify.go: every signer an admin, and a quorum of votes; every admin key
   on a cut-over. *)
Authorized(s, r) ==
  /\ r.signers \subseteq s.admins /\ Votes(s, r.signers) >= s.quorum
  /\ r.kind = "CutOver" => r.signers = s.admins

Valid(s, r) == Authorized(s, r) /\ Applies(s, r)

Apply(s, r) ==
  [admins   |-> CASE r.kind = "RemoveAdmin" -> s.admins \ {r.subj}
                  [] r.kind = "AddAdmin"    -> s.admins \cup {r.subj}
                  [] OTHER                  -> s.admins,
   quorum   |-> IF r.kind = "SetQuorum" THEN r.q ELSE s.quorum,
   nodes    |-> CASE r.kind = "AddNode"        -> s.nodes \cup {r.subj}
                  [] r.kind = "RemoveNode"     -> s.nodes \ {r.subj}
                  [] r.kind = "RotateIdentity" -> (s.nodes \ {r.subj}) \cup {r.to}
                  [] OTHER                     -> s.nodes,
   epoch    |-> IF Bumps(r.kind) THEN s.epoch + 1 ELSE s.epoch,
   need     |-> IF r.kind = "SetHolder" THEN r.q ELSE s.need,
   vouchers |-> IF r.kind = "SetVouchers" THEN r.q ELSE s.vouchers,
   schema   |-> CASE r.kind = "SchemaUpgrade" -> r.q
                  [] r.kind = "CutOver"       -> 1
                  [] OTHER                    -> s.schema]

(* applyProbe: a checkpoint has nothing to reissue. *)
ProbeApplies(s, r) == r.kind = "Checkpoint" \/ Applies(s, r)
ProbeApply(s, r) == IF r.kind = "Checkpoint" THEN s ELSE Apply(s, r)

(* State.Revokes and State.alreadyRevoked. *)
Revokes(s, r) ==
  \/ r.kind \in {"RemoveNode", "RemoveAdmin"}
  \/ r.kind = "SetQuorum" /\ r.q > s.quorum
  \/ r.kind = "SetHolder" /\ r.q > s.need
  \/ r.kind = "SetVouchers" /\ r.q > s.vouchers

AlreadyRevoked(s, r) ==
  CASE r.kind = "RemoveNode"  -> r.subj \notin s.nodes
    [] r.kind = "RemoveAdmin" -> r.subj \notin s.admins
    [] r.kind = "SetQuorum"   -> s.quorum >= r.q
    [] r.kind = "SetHolder"   -> s.need >= r.q
    [] r.kind = "SetVouchers" -> s.vouchers >= r.q
    [] OTHER                  -> FALSE

(* A record's content, which its SigHash covers: an epoch record's fresh
   secret sets every one apart. Copies are the records of one content. *)
Content(r) == <<r.parent, r.kind, r.subj, r.q, r.to>>
KeyOf(i) == IF i = 0 THEN <<"genesis">> ELSE rec[i].key
Copies(S, i) == IF i = 0 THEN {0} ELSE {j \in S \ {0} : rec[j].key = rec[i].key}

HRank(i) == IF i = 0 THEN 0 ELSE rec[i].hrank

(* The lowest hash stands for the copies. *)
Rep(G) == CHOOSE j \in G : \A k \in G : HRank(j) <= HRank(k)
Rec(G) == rec[Rep(G)]
ParentOf(G) == rec[Rep(G)].parent
SignersOf(G) == UNION {rec[j].signers : j \in G}

(* A disable record is noted where it hangs, never walked. *)
Walked(S) == {i \in S \ {0} : rec[i].kind # "Disable"}

Children(S, p) == {i \in Walked(S) : rec[i].parent = p}

(* childrenOf: what hangs from any copy of G, gathered into copies. *)
ChildGroups(S, G) == {Copies(S, c) : c \in {c \in Walked(S) : rec[c].parent \in G}}

RECURSIVE SubG(_, _)
SubG(S, G) == {G} \cup UNION {SubG(S, H) : H \in ChildGroups(S, G)}

RECURSIVE SubIds(_, _)
SubIds(S, i) == {i} \cup UNION {SubIds(S, j) : j \in Children(S, i)}

RECURSIVE Ancestors(_)
Ancestors(i) == IF i = 0 THEN {0} ELSE {i} \cup Ancestors(rec[i].parent)

BranchRemoves(S, G) == {Rec(H).subj : H \in {H \in SubG(S, G) : Rec(H).kind = "RemoveAdmin"}}

Max(X) == CHOOSE m \in X : \A x \in X : x <= m

(* The highest quorum a record of the branch at G raises it to, 0 for none. *)
BranchRaise(S, G) ==
  Max({0} \cup {Rec(H).q : H \in {H \in SubG(S, G) : Rec(H).kind = "SetQuorum" /\ Revokes(StateAt(ParentOf(H)), Rec(H))}})

(* The most keys a record of the branch at G asks of the pair, 0 for none. *)
BranchNeed(S, G) ==
  Max({0} \cup {Rec(H).q : H \in {H \in SubG(S, G) : Rec(H).kind = "SetHolder" /\ Revokes(StateAt(ParentOf(H)), Rec(H))}})

(* branchKeys: what the branch at G withdraws. *)
Withdrawn(S, G) == [ok |-> TRUE, removed |-> BranchRemoves(S, G), q |-> BranchRaise(S, G), need |-> BranchNeed(S, G)]
NoneWithdrawn == [ok |-> FALSE, removed |-> {}, q |-> 0, need |-> 0]

(* signedRecord.undoneBy: signers T, at state s, stand only by what W
   withdraws, the keys it removes taken together. *)
UndoneBy(s, T, W) ==
  /\ W.ok /\ (W.removed # {} \/ W.q > 0 \/ W.need > 0)
  /\ Votes([s EXCEPT !.need = Max({s.need, W.need})], T \ W.removed) < Max({s.quorum, W.q})

(* A record of the branch at G, its copies' signatures united, stands only by
   what W withdraws. *)
StandsBy(S, G, W) == \E H \in SubG(S, G) : UndoneBy(StateAt(ParentOf(H)), SignersOf(H), W)

(* The branch at G stands by what the branch at H withdraws. *)
Undone(S, G, H) == StandsBy(S, G, Withdrawn(S, H))

(* The branch at G holds a checkpoint with another after it. *)
Compacted(S, G) ==
  \E H \in SubG(S, G) : Rec(H).kind = "Checkpoint" /\
    \E K \in SubG(S, H) \ {H} : Rec(K).kind = "Checkpoint"

(* The branch at G holds a cut-over. *)
HoldsCutOver(S, G) == "CutOver" \in Kinds /\ \E H \in SubG(S, G) : Rec(H).kind = "CutOver"

(* pickPrimary: where a branch holds a cut-over, only those that do are
   eligible; among them, a branch undone by a sibling it does not undo in
   turn is out first; the rest go by checkpoints past the fork, revocation,
   then SigHash. Where every eligible branch is out, none can be settled,
   nor one set aside that withdraws authority the winner stands by. *)
Ranked(S, s, G, H) ==
  \/ Compacted(S, G) /\ ~Compacted(S, H)
  \/ Compacted(S, G) = Compacted(S, H) /\
       \/ Revokes(s, Rec(G)) /\ ~Revokes(s, Rec(H))
       \/ Revokes(s, Rec(G)) = Revokes(s, Rec(H)) /\ Rec(G).srank < Rec(H).srank

(* resolve's walk, over copies, each step's losers kept with whether fork
   choice could weigh them against the winner, where on the chain the winner
   is, what the winner's branch withdraws, what its own does, and whether
   the chain stopped there. A winner raising the schema past b, what this
   build reads, ends the chain before it. *)
RECURSIVE Walk(_, _, _, _)
Walk(S, ch, lost, b) ==
  LET C == ChildGroups(S, ch[Len(ch)])
  IN IF C = {} THEN <<ch, lost, FALSE>>
     ELSE LET U    == [G \in C |-> [H \in C |-> Undone(S, G, H)]]
              El   == IF \E G \in C : HoldsCutOver(S, G) THEN {G \in C : HoldsCutOver(S, G)} ELSE C
              Out  == {G \in El : \E H \in El \ {G} : U[G][H] /\ ~U[H][G]}
              cyc  == Out = El
              E    == IF cyc THEN El ELSE El \ Out
              s    == StateAt(Rep(ch[Len(ch)]))
              W    == CHOOSE G \in E : \A H \in E \ {G} : Ranked(S, s, G, H)
              stop == Rec(W).after.schema > b
              at   == IF stop THEN Len(ch) ELSE Len(ch) + 1
              conf == [G \in C |-> IF G \in El THEN cyc \/ (U[G][W] /\ U[W][G]) ELSE U[W][G]]
              more == lost \cup {<<G, conf[G], at, Withdrawn(S, W), Withdrawn(S, G), stop>> : G \in C \ {W}}
          IN IF stop THEN <<ch, more, TRUE>> ELSE Walk(S, Append(ch, W), more, b)

(* State.inEffect: what r does holds in s already, for a revocation what it
   withdraws or more. *)
InEffect(s, r, rv) ==
  CASE r.kind = "AddNode"        -> r.subj \in s.nodes
    [] r.kind = "RemoveNode"     -> r.subj \notin s.nodes
    [] r.kind = "AddAdmin"       -> r.subj \in s.admins
    [] r.kind = "RemoveAdmin"    -> r.subj \notin s.admins
    [] r.kind = "SetQuorum"      -> IF rv THEN s.quorum >= r.q ELSE s.quorum = r.q
    [] r.kind = "SetHolder"      -> IF rv THEN s.need >= r.q ELSE s.need = r.q
    [] r.kind = "SetVouchers"    -> IF rv THEN s.vouchers >= r.q ELSE s.vouchers = r.q
    [] r.kind = "RotateIdentity" -> r.subj \notin s.nodes /\ r.to \in s.nodes
    [] r.kind = "SchemaUpgrade"  -> s.schema >= r.q
    [] r.kind = "CutOver"        -> s.schema >= 1
    [] r.kind = "EpochBump"      -> s.epoch > StateAt(r.parent).epoch
    [] r.kind = "Checkpoint"     -> TRUE

Probed(p, r) == IF p.ok /\ ProbeApplies(p.s, r) THEN [ok |-> TRUE, s |-> ProbeApply(p.s, r)] ELSE p

(* judgeOrphan: a conflict, and the revocations to reissue. A revocation is
   probed against hd, from the head, a change that withdraws nothing against
   w, from the state after the record it lost to; a record in effect in a
   state of L.states is settled, and a record that stands only by what L.won
   withdraws is lost, neither redone nor a conflict. n says that a
   revocation is not settled. *)
RECURSIVE WalkOrphan(_, _, _, _, _)
WalkOrphan(S, G, w, hd, L) ==
  LET r      == Rec(G)
      rv     == Revokes(StateAt(r.parent), r)
      st     == \E s \in L.states : InEffect(s, r, rv)
      gone   == UndoneBy(StateAt(r.parent), SignersOf(G), L.won)
      judged == rv /\ ~st /\ ~gone
      h == CASE judged /\ ~hd.ok ->
                  [c |-> TRUE, u |-> {}, p |-> NoProbe]
             [] judged /\ AlreadyRevoked(hd.s, r) ->
                  [c |-> FALSE, u |-> {}, p |-> hd]
             [] judged /\ ProbeApplies(hd.s, r) ->
                  [c |-> FALSE, u |-> {Rep(G)}, p |-> [ok |-> TRUE, s |-> ProbeApply(hd.s, r)]]
             [] judged ->
                  [c |-> TRUE, u |-> {}, p |-> NoProbe]
             [] OTHER ->
                  [c |-> FALSE, u |-> {}, p |-> Probed(hd, r)]
      x == CASE ~w.ok -> [c |-> FALSE, p |-> NoProbe]
             [] rv \/ st \/ gone -> [c |-> FALSE, p |-> Probed(w, r)]
             [] ProbeApplies(w.s, r) -> [c |-> FALSE, p |-> [ok |-> TRUE, s |-> ProbeApply(w.s, r)]]
             [] OTHER -> [c |-> TRUE, p |-> NoProbe]
      kids == {WalkOrphan(S, H, x.p, h.p, L) : H \in ChildGroups(S, G)}
  IN [c |-> h.c \/ x.c \/ \E k \in kids : k.c, u |-> h.u \cup UNION {k.u : k \in kids},
      n |-> (rv /\ ~st) \/ \E k \in kids : k.n]

(* The chain ch from its record at from up to k, without the records that
   stand only by what W withdraws: what settles a branch fork choice could
   not weigh. *)
RECURSIVE Clean(_, _, _, _, _)
Clean(S, ch, from, k, W) ==
  IF k < from THEN StateAt(ParentOf(ch[from]))
  ELSE LET c == Clean(S, ch, from, k - 1, W)
       IN IF UndoneBy(c, SignersOf(ch[k]), W) \/ ~ProbeApplies(c, Rec(ch[k])) THEN c
          ELSE ProbeApply(c, Rec(ch[k]))

(* resolve: the chain, naming the copy each next record hangs from, and each
   branch off it judged as an orphan; one the winner's and it each undo, or
   beside a cycle, is a conflict while a revocation of it is still to redo,
   or, where it withdraws authority, not settled by the chain's records
   that stand without it. *)
Resolve(S, a, b) ==
  LET walk  == Walk(S, <<Copies(S, a)>>, {}, b)
      ch    == walk[1]
      n     == Len(ch)
      ids   == [k \in 1..n |-> IF k = n THEN Rep(ch[k]) ELSE ParentOf(ch[k + 1])]
      final == StateAt(ids[n])
      walks == {LET clean == r[2] /\ ~r[6] /\ (r[5].removed # {} \/ r[5].q > 0 \/ r[5].need > 0)
                    L == [states |-> IF clean THEN {Clean(S, ch, r[3], j, r[5]) : j \in r[3]..n}
                                     ELSE {StateAt(ids[j]) : j \in r[3]..n},
                          won    |-> IF r[2] THEN NoneWithdrawn ELSE r[4]]
                    w == WalkOrphan(S, r[1], [ok |-> TRUE, s |-> StateAt(ids[r[3]])], [ok |-> TRUE, s |-> final], L)
                IN [c |-> w.c \/ (r[2] /\ (w.u # {} \/ (clean /\ w.n))), u |-> w.u] : r \in walk[2]}
  IN [chain     |-> ids,
      onChain   |-> UNION {ch[k] : k \in 1..n},
      head      |-> ids[n],
      state     |-> final,
      alarm     |-> \E w \in walks : w.c,
      unrevoked |-> UNION {w.u : w \in walks},
      lost      |-> UNION {UNION SubG(S, r[1]) : r \in walk[2]},
      stop      |-> walk[3],
      disabled  |-> \E i \in S \ {0} : rec[i].kind = "Disable"]

Res(v) == res[v]

Build(v) == IF v \in NewBuild THEN 1 ELSE 0

(* Authority.TrustedState. *)
Trusted(v) == ~Res(v).alarm /\ ~rollback[v] /\ ~Res(v).disabled

----------------------------------------------------------------------------

Init ==
  /\ rec = <<>>
  /\ store = [v \in Validators |-> {0}]
  /\ anchor = [v \in Validators |-> 0]
  /\ floor = [v \in Validators |-> 0]
  /\ sfloor = [v \in Validators |-> 0]
  /\ rollback = [v \in Validators |-> FALSE]
  /\ res = [v \in Validators |-> Resolve({0}, 0, Build(v))]
  /\ owed = <<>>
  /\ beacon = [v \in Validators |-> [u \in Validators |-> <<0, 0>>]]

Subjects(kind) ==
  CASE kind = "AddNode"                        -> Nodes \ Spares
    [] kind \in {"RemoveNode", "RotateIdentity"} -> Nodes
    [] kind \in {"AddAdmin", "RemoveAdmin"}     -> Keys
    [] OTHER                                    -> {"-"}

Quorums(kind) ==
  CASE kind = "SetQuorum"                     -> 1..Cardinality(Holders)
    [] kind \in {"SetHolder", "SetVouchers"} -> 1..2
    [] kind = "SchemaUpgrade"                 -> {1}
    [] OTHER                                  -> {0}

Tos(kind) == IF kind = "RotateIdentity" THEN Spares ELSE {"-"}

(* The signer sets an honest quorum makes: none without one of its keys. *)
Minimal(s) == {S \in SUBSET s.admins : Votes(s, S) >= s.quorum /\ \A k \in S : Votes(s, S \ {k}) < s.quorum}

(* Authority.Learn and settle: a record whose parent v holds, refused unless
   authorized there or where it would take the schema below the one adopted;
   below the epoch floor, stored under a rollback alarm, unless the chain
   stops at a schema this build lacks and no lost branch reached the floor. *)
Take(v, i) ==
  LET S == store[v] \cup {i}
      R == Resolve(S, anchor[v], Build(v))
      below == R.state.epoch < floor[v]
      reached == \E j \in R.lost : Bumps(rec[j].kind) /\ rec[j].after.epoch >= floor[v]
      alarmed == below /\ ~(R.stop /\ ~reached)
  IN /\ R.state.schema >= sfloor[v]
     /\ store' = [store EXCEPT ![v] = S]
     /\ rollback' = [rollback EXCEPT ![v] = alarmed]
     /\ floor' = [floor EXCEPT ![v] = IF alarmed THEN @ ELSE Max({@, R.state.epoch})]
     /\ sfloor' = [sfloor EXCEPT ![v] = IF alarmed THEN @ ELSE Max({@, R.state.schema})]
     /\ res' = [res EXCEPT ![v] = R]

(* A record of r's content is written: a copy takes the content's SigHash
   order and sorts below or above the copies there are; a content new takes
   an order of its own. At most two copies, which a store always keeps. *)
Write(r, by) ==
  /\ Len(rec) < MaxRecords
  /\ LET same  == {j \in Ids : ~Bumps(r.kind) /\ Content(rec[j]) = Content(r)}
         used  == {rec[j].srank : j \in Ids}
     IN /\ same = {} \/ CopiesWritten \/ by = "none"
        /\ Cardinality(same) < 2
        /\ \A j \in same : rec[j].signers # r.signers
        /\ \E sr \in (IF same = {} THEN (1..MaxRecords) \ used ELSE {rec[CHOOSE j \in same : TRUE].srank}),
              hr \in (IF same = {} THEN {1} ELSE {0, 2}) :
             LET full == r @@ [srank |-> sr, hrank |-> hr,
                               key |-> IF Bumps(r.kind) THEN <<Len(rec) + 1>> ELSE Content(r)]
             IN /\ rec' = Append(rec, full)
                /\ owed' = IF by # "none" /\ AuthorTakesIn THEN <<by, Len(rec) + 1>> ELSE <<>>
  /\ UNCHANGED <<store, anchor, floor, sfloor, rollback, res, beacon>>

(* An admin's change on the head its device v holds, signed by just a
   quorum, a cut-over by every admin key. *)
Change(v) ==
  \E kind \in Kinds \ {"Disable"} :
    LET p == Res(v).head
        s == StateAt(p)
    IN \E subj \in Subjects(kind), q \in Quorums(kind), to \in Tos(kind),
          signers \in IF kind = "CutOver" THEN {s.admins} ELSE Minimal(s) :
         LET r == [parent |-> p, kind |-> kind, subj |-> subj, q |-> q, to |-> to, signers |-> signers]
         IN /\ Valid(s, r)
            /\ Write(r @@ [after |-> Apply(s, r)], v)

(* Another set of admins signing what v holds: a copy. *)
Countersign(v) ==
  /\ CopiesWritten
  /\ \E i \in store[v] \ {0} :
       LET s == StateAt(rec[i].parent)
       IN /\ ~Bumps(rec[i].kind) /\ rec[i].kind # "Disable"
          /\ \E signers \in {S \in SUBSET s.admins : Votes(s, S) >= s.quorum} :
               Write([parent |-> rec[i].parent, kind |-> rec[i].kind, subj |-> rec[i].subj, q |-> rec[i].q,
                      to |-> rec[i].to, signers |-> signers, after |-> rec[i].after], v)

(* The attacker's keys sign a change on any record, authorized or not. *)
Forge ==
  /\ Compromised # {}
  /\ \E p \in {0} \cup {i \in Ids : rec[i].kind # "Disable"}, kind \in Kinds \ {"Disable"} :
       LET s == StateAt(p)
       IN \E subj \in Subjects(kind), q \in Quorums(kind), to \in Tos(kind), signers \in (SUBSET Compromised) \ {{}} :
            LET r == [parent |-> p, kind |-> kind, subj |-> subj, q |-> q, to |-> to, signers |-> signers]
            IN /\ Applies(s, r)
               /\ Write(r @@ [after |-> Apply(s, r)], "none")

(* Whoever holds a break-glass secret ends the network on any record. *)
WriteDisable ==
  /\ "Disable" \in Kinds
  /\ \E p \in {0} \cup {i \in Ids : rec[i].kind # "Disable"} :
       Write([parent |-> p, kind |-> "Disable", subj |-> "-", q |-> 0, to |-> "-", signers |-> {},
              after |-> StateAt(p)], "none")

(* A record past a schema this build lacks is dropped, not stored. *)
Deliver(v, i) ==
  /\ i \notin store[v]
  /\ rec[i].parent \in store[v]
  /\ StateAt(rec[i].parent).schema <= Build(v)
  /\ rec[i].kind = "Disable" \/ Valid(StateAt(rec[i].parent), rec[i])
  /\ Take(v, i)
  /\ UNCHANGED <<rec, anchor, beacon>>

(* A hello: v hears u's head and anchor, which it keeps until the next. *)
Hear(v, u) ==
  /\ CompactPolicy = "heard"
  /\ u # v
  /\ beacon' = [beacon EXCEPT ![v][u] = <<Res(u).head, anchor[u]>>]
  /\ UNCHANGED <<rec, store, anchor, floor, sfloor, rollback, res, owed>>

(* daemon.compactWhenSettled: every other device was last heard with a head
   on or past the newest checkpoint, or with an anchor on or past the target,
   as far as v holds what it names. *)
Heard(v, newest, target) ==
  \/ \A u \in Validators \ {v} : beacon[v][u][1] \in store[v] /\ newest \in Ancestors(beacon[v][u][1])
  \/ \E u \in Validators \ {v} : beacon[v][u][2] \in store[v] /\ target \in Ancestors(beacon[v][u][2])

(* Authority.Compact: to the checkpoint before the newest on the chain,
   refused under an alarm or with a revocation to redo. *)
Compact(v) ==
  /\ CompactPolicy # "none"
  /\ Trusted(v)
  /\ ~Res(v).stop
  /\ Res(v).unrevoked = {}
  /\ LET ch  == Res(v).chain
         cps == SelectSeq(SubSeq(ch, 2, Len(ch)), LAMBDA i : rec[i].kind = "Checkpoint")
         a   == cps[Len(cps) - 1]
         S   == UNION {SubIds(store[v], c) : c \in Copies(store[v], a)}
     IN /\ Len(cps) >= 2
        /\ CompactPolicy = "heard" => Heard(v, cps[Len(cps)], a)
        /\ anchor' = [anchor EXCEPT ![v] = a]
        /\ store' = [store EXCEPT ![v] = S]
        /\ res' = [res EXCEPT ![v] = Resolve(S, a, Build(v))]
  /\ UNCHANGED <<rec, floor, sfloor, rollback, beacon>>

(* The author's device takes its record in before anything else happens. *)
Next ==
  IF owed # <<>>
  THEN Deliver(owed[1], owed[2]) /\ owed' = <<>>
  ELSE \/ \E v \in Validators : Change(v) \/ Countersign(v)
       \/ Forge
       \/ WriteDisable
       \/ (\E v \in Validators, i \in Ids : Deliver(v, i)) /\ UNCHANGED owed
       \/ (\E v \in Validators : Compact(v)) /\ UNCHANGED owed
       \/ \E v, u \in Validators : Hear(v, u)

Spec == Init /\ [][Next]_vars

(* Keys alike are interchangeable, and so are the validators. *)
Symmetry ==
  Permutations((Keys \ PairedKeys) \ Compromised) \cup Permutations(PairedKeys \ Compromised)
    \cup Permutations(Validators)

----------------------------------------------------------------------------
(* The properties. *)

(* Every record on a chain has its quorum at its parent. *)
QuorumOnChain ==
  \A v \in Validators : \A i \in Res(v).onChain \ {0} : Authorized(StateAt(rec[i].parent), rec[i])

(* No trusted state is below the epoch floor. *)
FloorHolds == \A v \in Validators : Trusted(v) => Res(v).state.epoch >= floor[v]

(* The branches off v's chain, each with the chain's record beside it. *)
Beside(v) ==
  LET R  == Res(v)
      gs == [k \in 1..Len(R.chain) |-> Copies(store[v], R.chain[k])]
  IN UNION {{<<O, gs[k + 1], k + 1>> : O \in ChildGroups(store[v], gs[k]) \ {gs[k + 1]}} : k \in 1..(Len(gs) - 1)}

(* On a trusted chain, a revocation beside it lost to no branch with a record
   that keeps its quorum only by keys the revocation's branch removes and
   the winning branch keeps, its copies' signatures united. Stated apart
   from Undone, which the code's rule mirrors. *)
RemovedKeyUndoesNoRevocation ==
  \A v \in Validators :
    Trusted(v) => \A b \in Beside(v) :
      Revokes(StateAt(ParentOf(b[1])), Rec(b[1])) =>
        LET gone == BranchRemoves(store[v], b[1]) \ BranchRemoves(store[v], b[2])
        IN \A H \in SubG(store[v], b[2]) :
             Votes(StateAt(ParentOf(H)), SignersOf(H) \ gone) >= StateAt(ParentOf(H)).quorum

(* The keys a removal of which a chain record cannot stand by: those the
   branch beside removes (gone), and those added past the fork, from the
   chain's record at from up to k, by records standing only by such keys. *)
RECURSIVE Tainted(_, _, _, _, _)
Tainted(S, chain, from, k, gone) ==
  IF k < from THEN gone
  ELSE LET T == Tainted(S, chain, from, k - 1, gone)
           r == rec[chain[k]]
           s == StateAt(r.parent)
       IN IF r.kind = "AddAdmin" /\ Votes(s, SignersOf(Copies(S, chain[k])) \ T) < s.quorum THEN T \cup {r.subj} ELSE T

(* On a trusted chain, an admin key a branch beside it removes, and that is
   no admin at its head, was removed there by a record that keeps its quorum
   without the keys that branch removes and those they added: a removed key
   settles no removal, its own included, by removing its remover. Stated
   apart from Clean, which the code's rule mirrors, and for configurations
   in which no record changes the quorum. *)
RemovedKeySettlesNoRemoval ==
  \A v \in Validators :
    Trusted(v) => \A b \in Beside(v) :
      LET S     == store[v]
          chain == Res(v).chain
          gone  == BranchRemoves(S, b[1])
      IN \A H \in SubG(S, b[1]) :
           (/\ Rec(H).kind = "RemoveAdmin"
            /\ Rec(H).subj \in StateAt(chain[b[3] - 1]).admins
            /\ Rec(H).subj \notin Res(v).state.admins) =>
             \E j \in b[3]..Len(chain) :
               LET r == rec[chain[j]]
                   s == StateAt(r.parent)
               IN /\ r.kind = "RemoveAdmin" /\ r.subj = Rec(H).subj
                  /\ Votes(s, SignersOf(Copies(S, chain[j])) \ Tainted(S, chain, b[3], j - 1, gone)) >= s.quorum

(* A raised quorum, or more keys asked of a holder, beside a trusted chain
   lost to no branch the attacker's keys signed with fewer votes than it
   leaves, those it stripped (M33, "A raise undone by a ground revocation"),
   unless the chain held it in effect past the fork. *)
RaiseHoldsAgainstStrippedKeys ==
  \A v \in Validators :
    Trusted(v) => \A b \in Beside(v) :
      LET r == Rec(b[1])
          W == [ok |-> TRUE, removed |-> {}, q |-> IF r.kind = "SetQuorum" THEN r.q ELSE 0,
                need |-> IF r.kind = "SetHolder" THEN r.q ELSE 0]
      IN (r.kind \in {"SetQuorum", "SetHolder"} /\ Revokes(StateAt(ParentOf(b[1])), r)) =>
           \/ SignersOf(b[2]) \cap Compromised = {}
           \/ ~UndoneBy(StateAt(ParentOf(b[2])), SignersOf(b[2]), W)
           \/ \E j \in b[3]..Len(Res(v).chain) : InEffect(StateAt(Res(v).chain[j]), r, TRUE)

(* A change that withdraws nothing, taken in on a validator's head without a
   sibling, raises no fork alarm: what was lost and redone stays settled (M33,
   "A settled orphan that alarms later"). One signed by a key a lost branch
   removes may: the branches then stand by keys each other removes. *)
ExtendingRaisesNoAlarm ==
  [][\A v \in Validators, i \in Ids :
       (/\ i \notin store[v] /\ i \in store'[v] /\ anchor'[v] = anchor[v]
        /\ rec[i].parent = Res(v).head
        /\ ChildGroups(store[v], Copies(store[v], rec[i].parent)) = {}
        /\ ~Revokes(StateAt(rec[i].parent), rec[i])
        /\ rec[i].signers \cap UNION {BranchRemoves(store[v], b[1]) : b \in Beside(v)} = {}
        /\ ~Res(v).alarm) => ~res'[v].alarm]_vars

(* Nothing left that a validator could take in. *)
Quiescent ==
  \A v \in Validators : \A i \in Ids :
    i \notin store[v] => rec[i].parent \notin store[v] \/ StateAt(rec[i].parent).schema > Build(v)

(* Validators that trust their state and read its schema hold one head, any
   copy of it. *)
Agreement ==
  Quiescent => \A u, v \in Validators :
    Trusted(u) /\ Trusted(v) /\ ~Res(u).stop /\ ~Res(v).stop => KeyOf(Res(u).head) = KeyOf(Res(v).head)

(* Validators that trust their state hold one head, and a fork alarm is
   raised everywhere or nowhere among builds alike. *)
Convergence ==
  Quiescent => /\ Agreement
               /\ \A u, v \in Validators : Build(u) = Build(v) => Res(u).alarm = Res(v).alarm

(* A branch that stands only by keys the attacker holds and withdraws no
   authority, beside a chain no record of which they signed and whose branch
   removes them all, raises no fork alarm: what it says is lost. *)
RemovedKeysBranchRaisesNoAlarm ==
  \A v \in Validators :
    (/\ Beside(v) # {}
     /\ \A i \in Res(v).onChain \ {0} : rec[i].signers \cap Compromised = {}
     /\ \A b \in Beside(v) :
          /\ Compromised \subseteq BranchRemoves(store[v], b[2])
          /\ BranchRemoves(store[v], b[1]) = {} /\ BranchRaise(store[v], b[1]) = 0 /\ BranchNeed(store[v], b[1]) = 0
          /\ \A H \in SubG(store[v], b[1]) : SignersOf(H) \subseteq Compromised) => ~Res(v).alarm

(* A cut-over on a chain is signed by every admin key at its parent. Stated
   apart from Authorized. *)
CutOverSignedByEveryAdmin ==
  \A v \in Validators : \A i \in Res(v).onChain \ {0} :
    rec[i].kind = "CutOver" => StateAt(rec[i].parent).admins \subseteq rec[i].signers

(* A revocation beside a chain, lost to a branch holding a cut-over that its
   own does not, holds on the chain past the fork, is to be redone, or
   alarms, while its signers keep a quorum at the head: rule 0 undoes no
   revocation for good. *)
RevocationOutlivesCutOver ==
  \A v \in Validators : \A b \in Beside(v) :
    (/\ Revokes(StateAt(ParentOf(b[1])), Rec(b[1]))
     /\ HoldsCutOver(store[v], b[2]) /\ ~HoldsCutOver(store[v], b[1])
     /\ Votes(Res(v).state, SignersOf(b[1]) \cap Res(v).state.admins) >= Res(v).state.quorum) =>
       \/ Res(v).alarm
       \/ Rep(b[1]) \in Res(v).unrevoked
       \/ \E j \in b[3]..Len(Res(v).chain) : InEffect(StateAt(Res(v).chain[j]), Rec(b[1]), TRUE)

(* Witnesses: each is broken by the shortest behaviour reaching a rule of
   fork choice, whose trace trust/log then replays. *)
WitnessRemovedKeyAlarms ==
  ~\E v \in Validators : \E b \in Beside(v) :
     /\ Res(v).alarm
     /\ \E H \in SubG(store[v], b[1]) :
          /\ Rec(H).kind = "RemoveAdmin" /\ Rec(H).signers \cap Compromised = {}
          /\ Rec(H).subj \in Compromised \ Res(v).state.admins

WitnessCheckpointsOutrank ==
  ~\E v \in Validators : \E b \in Beside(v) :
     Compacted(store[v], b[2]) /\ ~Compacted(store[v], b[1]) /\ Revokes(StateAt(ParentOf(b[1])), Rec(b[1]))

WitnessJudgedBeside ==
  ~\E v \in Validators : \E b \in Beside(v) :
     /\ Rec(b[1]).kind = "RotateIdentity" /\ Rec(b[1]).to \notin Res(v).state.nodes
     /\ ~ProbeApplies(Res(v).state, Rec(b[1])) /\ ~Res(v).alarm

WitnessLostUpgrade == ~\E v \in Validators : \E b \in Beside(v) : Rec(b[1]).kind = "SchemaUpgrade"

WitnessCutOverOutranksRevocation ==
  ~\E v \in Validators : \E b \in Beside(v) :
     /\ HoldsCutOver(store[v], b[2]) /\ ~HoldsCutOver(store[v], b[1])
     /\ Revokes(StateAt(ParentOf(b[1])), Rec(b[1]))

WitnessSiblingCutOvers ==
  ~\E v \in Validators : \E b \in Beside(v) : Rec(b[1]).kind = "CutOver" /\ Rec(b[2]).kind = "CutOver"

WitnessUpgradeRuledOut ==
  ~\E v \in Validators : \E b \in Beside(v) :
     /\ Rec(b[1]).kind = "SchemaUpgrade" /\ Rec(b[1]).srank < Rec(b[2]).srank
     /\ ~Revokes(StateAt(ParentOf(b[2])), Rec(b[2])) /\ ~Compacted(store[v], b[2])

(* Under fair delivery the validators take in all they can. *)
Settles == <>Quiescent

(* No validator's state is at a schema its build does not read. *)
StopHoldsBelow == \A v \in Validators : Res(v).state.schema <= Build(v)

(* A disable record held ends the network for good. *)
DisableIsFinal == [][\A v \in Validators : Res(v).disabled => res'[v].disabled]_vars

=============================================================================
