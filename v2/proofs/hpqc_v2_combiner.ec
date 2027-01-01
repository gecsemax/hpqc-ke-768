(* HPQC-KE/768 v2 -- machine-checked STANDARD-MODEL argument for the key schedule.
   No random oracle and no dual-PRF / swap-PRF assumption is used.

     K_master = KMAC(K_ID, tau ; "...auth") (+) KMAC(ss_hybrid, tau ; "...kem")
     children = KMAC(K_master, label)

   Part 1 (SplitKey): the XOR combiner is a PRF as soon as ONE key is secret,
                      the other one being chosen by the adversary.
   Part 2 (Session) : if the KEM is IND-CPA, all keys derived in a completed session
                      are indistinguishable from independent random keys,
                      EVEN IF the adversary chooses K_ID and the transcript.

   NOT covered here: X-Wing itself (the IND-CPA premise; cite ePrint 2024/039), the
   link KMAC256 = PRF, authentication (see the symbolic model), multi-session
   composition, side channels.

   Check with:  easycrypt hpqc_v2_combiner.ec      (tested: r2023.09, Z3 4.8.12)     *)

require import AllCore Distr DBool SmtMap.
require BitWord.

clone import BitWord as W256 with op n <- 256 proof gt0_n by done.
import DWord.

(* uniform 256-bit strings *)
op dkey : word distr = dunifin.

lemma dkey_ll : is_lossless dkey by exact dunifin_ll.
lemma dkey_fu : is_full dkey by exact dunifin_fu.
lemma dkey_uni: is_uniform dkey by exact dunifin_uni.

lemma xorKl (a b : word) : a +^ (a +^ b) = b.
proof. by rewrite xorwA xorwK xorwC xorw0. qed.

(* ------------------------------------------------------------------ *)
(* PRF security, real-or-random, lazily sampled random function        *)
(* ------------------------------------------------------------------ *)
abstract theory Prf.
type D.
op F : word -> D -> word.

module type Oracle = { proc f(x : D) : word }.
module type Dist (O : Oracle) = { proc run() : bool }.

module Real = {
  var k : word
  proc init() = { k <$ dkey; }
  proc f(x : D) : word = { return F k x; }
}.

module RF = {
  var m : (D, word) fmap
  proc init() = { m <- empty; }
  proc f(x : D) : word = {
    var r;
    if (x \notin m) { r <$ dkey; m.[x] <- r; }
    return oget m.[x];
  }
}.

module GReal (A : Dist) = {
  proc main() = { var b; Real.init(); b <@ A(Real).run(); return b; }
}.
module GRand (A : Dist) = {
  proc main() = { var b; RF.init(); b <@ A(RF).run(); return b; }
}.
end Prf.

(* ------------------------------------------------------------------ *)
(* Part 1: split-key PRF                                               *)
(* ------------------------------------------------------------------ *)
abstract theory SplitKey.
type tau.
op Fk : word -> tau -> word.      (* branch whose key the adversary picks *)
op Fs : word -> tau -> word.      (* branch whose key stays secret        *)

clone import Prf as P with type D <- tau, op F <- Fs.

module type Adv (O : Oracle) = {
  proc choose() : word {}
  proc guess()  : bool { O.f }
}.

module Comb = {
  var ka : word
  proc f(t : tau) : word = { return Fk ka t +^ Fs Real.k t; }
}.

module SReal (A : Adv) = {
  proc main() = {
    var b;
    Comb.ka <@ A(Comb).choose();
    Real.init();
    b <@ A(Comb).guess();
    return b;
  }
}.
module SRand (A : Adv) = {
  proc main() = {
    var b;
    Comb.ka <@ A(RF).choose();
    RF.init();
    b <@ A(RF).guess();
    return b;
  }
}.

(* the reduction: a PRF distinguisher against Fs *)
module B (A : Adv) (O : Oracle) = {
  module S = {
    proc f(t : tau) : word = { var r; r <@ O.f(t); return Fk Comb.ka t +^ r; }
  }
  proc run() = { var b; Comb.ka <@ A(S).choose(); b <@ A(S).guess(); return b; }
}.

section.
declare module A <: Adv {-Real, -RF, -Comb}.

lemma sreal &m : Pr[SReal(A).main() @ &m : res] = Pr[GReal(B(A)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={glob Comb, glob Real}); first by proc; inline *; auto.
swap{2} 1 1; auto.
by call (_: true); auto.
qed.

lemma srand &m : Pr[SRand(A).main() @ &m : res] = Pr[GRand(B(A)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: forall t, RF.m{1}.[t] = omap (fun r => Fk Comb.ka{2} t +^ r) RF.m{2}.[t]).
+ proc; inline *; sp.
  if{1}.
  - rcondt{2} 1.
    + by move=> &m0; auto => /> &hr inv; rewrite !domE inv; case: (RF.m{hr}.[x{m0}]).
    wp; rnd (fun r => Fk Comb.ka{2} x{1} +^ r); auto => /> &1 &2 inv nin.
    split; first by move=> r _; rewrite xorKl.
    move=> _ r _; split; first by rewrite xorKl.
    move=> _; split; first by rewrite !get_set_sameE /= xorKl.
    by move=> t0; rewrite !get_setE; case: (t0 = t{2}) => [-> /= | _ /=]; [rewrite xorKl | apply inv].
  rcondf{2} 1.
  + by move=> &m0; auto => /> &hr inv; rewrite !domE inv; case: (RF.m{hr}.[x{m0}]).
  by auto => /> &1 &2 inv; rewrite domE inv; case: (RF.m{2}.[t{2}]).
swap{2} 1 1; auto; call (_: true); auto => />; smt(emptyE).
qed.

(* Adv_splitkey(A) = Adv_PRF(B(A)) -- tight *)
lemma split_key_prf &m :
  `| Pr[SReal(A).main() @ &m : res] - Pr[SRand(A).main() @ &m : res] |
  = `| Pr[GReal(B(A)).main() @ &m : res] - Pr[GRand(B(A)).main() @ &m : res] |.
proof. by rewrite (sreal &m) (srand &m). qed.
end section.
end SplitKey.

(* both directions for the actual combiner *)
type tau.
op Fauth : word -> tau -> word.   (* KMAC256(K_ID, tau ; "HPQC-KE/768 v2 auth")      *)
op Fkem  : word -> tau -> word.   (* KMAC256(ss_hybrid, tau ; "HPQC-KE/768 v2 kem")  *)

(* K_ID leaked, ss_hybrid secret *)
clone SplitKey as KemSecret  with type tau <- tau, op Fk <- Fauth, op Fs <- Fkem.
(* KEM completely broken, K_ID secret *)
clone SplitKey as AuthSecret with type tau <- tau, op Fk <- Fkem,  op Fs <- Fauth.

(* ------------------------------------------------------------------ *)
(* Part 2: one session, K_ID and tau adversarially chosen              *)
(* ------------------------------------------------------------------ *)
type pkey, skey, ctxt, label.
op dkg  : (pkey * skey) distr.
op denc : pkey -> (ctxt * word) distr.
op Fch  : word -> label -> word.  (* children: KMAC256(K_master, . ; label)          *)

(* KEM IND-CPA, real-or-random *)
module type KemAdv = { proc run(pk : pkey, c : ctxt, k : word) : bool }.
module Cpa (A : KemAdv) = {
  proc real() = {
    var pk, sk, c, k, b;
    (pk, sk) <$ dkg; (c, k) <$ denc pk; b <@ A.run(pk, c, k); return b;
  }
  proc rand() = {
    var pk, sk, c, k, k', b;
    (pk, sk) <$ dkg; (c, k) <$ denc pk; k' <$ dkey; b <@ A.run(pk, c, k'); return b;
  }
}.

clone import Prf as PK with type D <- tau,   op F <- Fkem.
clone import Prf as PC with type D <- label, op F <- Fch.

module type SesAdv (O : PC.Oracle) = {
  proc choose(pk : pkey, c : ctxt) : word * tau {}
  proc guess() : bool { O.f }
}.

(* adversary sees pk, ct, picks (K_ID, tau), then queries derived keys by label *)
module Ses (A : SesAdv) = {
  proc real() = {
    var pk, sk, c, ss, kid, t, b;
    (pk, sk) <$ dkg; (c, ss) <$ denc pk;
    (kid, t) <@ A(PC.Real).choose(pk, c);
    PC.Real.k <- Fauth kid t +^ Fkem ss t;
    b <@ A(PC.Real).guess();
    return b;
  }
  proc ideal() = {
    var pk, sk, c, ss, kid, t, b;
    (pk, sk) <$ dkg; (c, ss) <$ denc pk;
    (kid, t) <@ A(PC.RF).choose(pk, c);
    PC.RF.init();
    b <@ A(PC.RF).guess();
    return b;
  }
}.

module BK (A : SesAdv) : KemAdv = {
  proc run(pk : pkey, c : ctxt, k : word) = {
    var kid, t, b;
    (kid, t) <@ A(PC.Real).choose(pk, c);
    PC.Real.k <- Fauth kid t +^ Fkem k t;
    b <@ A(PC.Real).guess();
    return b;
  }
}.
module BP (A : SesAdv) (O : PK.Oracle) = {
  proc run() = {
    var pk, sk, c, ss, kid, t, r, b;
    (pk, sk) <$ dkg; (c, ss) <$ denc pk;
    (kid, t) <@ A(PC.Real).choose(pk, c);
    r <@ O.f(t);
    PC.Real.k <- Fauth kid t +^ r;
    b <@ A(PC.Real).guess();
    return b;
  }
}.
module BC (A : SesAdv) (O : PC.Oracle) = {
  proc run() = {
    var pk, sk, c, ss, kid, t, b;
    (pk, sk) <$ dkg; (c, ss) <$ denc pk;
    (kid, t) <@ A(O).choose(pk, c);
    b <@ A(O).guess();
    return b;
  }
}.

section.
declare module A <: SesAdv {-PC.Real, -PC.RF, -PK.Real, -PK.RF}.

local lemma h1 &m : Pr[Ses(A).real() @ &m : res] = Pr[Cpa(BK(A)).real() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={PC.Real.k}); first by proc; auto.
by wp; call (_: true); auto.
qed.

local lemma h2 &m : Pr[Cpa(BK(A)).rand() @ &m : res] = Pr[PK.GReal(BP(A)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={PC.Real.k}); first by proc; auto.
wp; call (_: true).
swap{2} 1 2; auto.
qed.

local lemma h3 &m : Pr[PK.GRand(BP(A)).main() @ &m : res] = Pr[PC.GReal(BC(A)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={PC.Real.k}); first by proc; auto.
swap{2} 1 3.
rcondt{1} 6; first by move=> &m0; wp; call (_: true); auto => />; smt(mem_empty).
wp; rnd (fun r => Fauth kid{1} t{1} +^ r); wp; call (_: true); auto => />.
move=> _ _ _ _ kt; split; first by move=> k _; rewrite xorKl.
move=> _ r _; split; first by rewrite xorKl.
by move=> _; rewrite get_set_sameE.
qed.

local lemma h4 &m : Pr[PC.GRand(BC(A)).main() @ &m : res] = Pr[Ses(A).ideal() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={PC.RF.m}); first by sim.
swap{1} 1 3.
by wp; call (_: true); auto.
qed.

lemma session_keys_indist &m :
  `| Pr[Ses(A).real() @ &m : res] - Pr[Ses(A).ideal() @ &m : res] |
  <= `| Pr[Cpa(BK(A)).real() @ &m : res] - Pr[Cpa(BK(A)).rand() @ &m : res] |
   + `| Pr[PK.GReal(BP(A)).main() @ &m : res] - Pr[PK.GRand(BP(A)).main() @ &m : res] |
   + `| Pr[PC.GReal(BC(A)).main() @ &m : res] - Pr[PC.GRand(BC(A)).main() @ &m : res] |.
proof. by rewrite (h1 &m) -(h4 &m) (h2 &m) -(h3 &m) /#. qed.
end section.
