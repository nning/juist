------------------------------- MODULE Trace -------------------------------
(* Log, with the constants a trace needs, for trust/log's
   TestTheCodeFollowsTheModelsTraces to replay against the code: what each
   validator should see after each step is Log's res. *)
EXTENDS Log

VARIABLE setup

TraceInit ==
  /\ Init
  /\ setup = [keys |-> Keys, nodes |-> Nodes, validators |-> Validators,
              admins |-> GenesisAdmins, quorum |-> GenesisQuorum, members |-> GenesisNodes,
              paired |-> PairedKeys, pairNeeded |-> PairNeeded,
              cutOver |-> "CutOver" \in Kinds, newBuild |-> NewBuild]

TraceSpec == TraceInit /\ [][Next /\ UNCHANGED setup]_<<vars, setup>>

TraceFairSpec ==
  TraceSpec /\ \A v \in Validators, i \in 1..MaxRecords :
    WF_<<vars, setup>>(i \in Ids /\ owed = <<>> /\ Deliver(v, i) /\ UNCHANGED <<owed, setup>>)

=============================================================================
