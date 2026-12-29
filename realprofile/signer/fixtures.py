"""Filed fixture constants for the milestone 2E signer tests.

Representative fixtures for the signer, regenerated here per
design decision D2-14 (deterministic, labeled, in the repo): the
adopted closure Fixture 1 of the covspec-0.4.1 closure fixtures
(book: strategy/COVENANT-APPROVAL-FIXTURES-v0.4-CLOSURE-DRAFT.md,
part of the accepted governing set) and its Fixture 24
substituted configuration. Every value below is copied from that
filed text; the 2E battery asserts each digest against its block
before any signing is exercised, so a transcription error fails
loudly rather than silently testing the wrong fixture.

These are synthetic laboratory fixtures. The keys are derived
from labeled strings stated openly in the filed text; anyone can
reproduce them, which is exactly why they are test material and
never operational.
"""

from __future__ import annotations

# -- The signing configuration of record (COVCFG1) ----------------
COVCFG1_TEXT = """COVCFG1
signing_identity_ref=signing-boundary-1.regular-key
boundary=signing-boundary-1
source=r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59
network_profile=xrpl-testnet
auth_profile=real-1
signature_mode=regular-key
authorized_public_key=EDBC7F7AEE6945229812C94B70CB53B829171723BF4931D2ABC8D17AFB5BC49500"""
COVCFG1_DIGEST = ("c47621c081d9da4fef263eff531fb02553702792d3139b46e"
                  "97c8ee161780c7d")
AUTHORIZED_PUBLIC_KEY = ("EDBC7F7AEE6945229812C94B70CB53B829171723BF4"
                         "931D2ABC8D17AFB5BC49500")

# Fixture 24: the same block with exactly one field substituted.
COVCFG1_SUBSTITUTED_TEXT = """COVCFG1
signing_identity_ref=signing-boundary-1.regular-key
boundary=signing-boundary-1
source=r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59
network_profile=xrpl-testnet
auth_profile=real-1
signature_mode=regular-key
authorized_public_key=ED9DF727DDD8DE3360E6E1831BE8B638F2E7437B642E34E7A1A918963615B0C804"""
COVCFG1_SUBSTITUTED_DIGEST = ("6ab433c609026ab4643c5eca147eca9eda0186b"
                              "2ea1f6417374f620c0869c2f5")

# -- The policy of record (Annex C example P-EX-3) -----------------
P_EX_3_TEXT = """COVPOL1
policy_id=policy-2
version=1
predecessor_digest=0000000000000000000000000000000000000000000000000000000000000000
principal_id=agent-1
approver_id=approver-1
network=xrpl-testnet
source=r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59
tx_type=Payment
destinations=rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn
destination_tag_mode=prohibited
destination_tags=
max_amount_per_op=2000000
max_amount_cumulative=3000000
max_fee_per_op=100
max_fee_cumulative=300
max_approval_age_ledgers=1000
signature_mode=regular-key
signing_authority_digest=c47621c081d9da4fef263eff531fb02553702792d3139b46e97c8ee161780c7d"""
P_EX_3_DIGEST = ("2c7c66fd711ee2e393f7efcd7de23b1beeb4121306ef9fe1"
                 "04a011bedd4972ed")

# -- The mandate (COVMAN2) -----------------------------------------
COVMAN2_TEXT = """COVMAN2
mandate_id=mandate-2
principal=agent-1
approver=approver-1
network_profile=xrpl-testnet
auth_profile=real-1
interpretation_revision=covspec-0.4.1
policy_id=policy-2
policy_digest=2c7c66fd711ee2e393f7efcd7de23b1beeb4121306ef9fe104a011bedd4972ed
source=r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59
signing_identity_ref=signing-boundary-1.regular-key
allowance_per_op_principal=2000000
allowance_cumulative_principal=3000000
allowance_per_op_fee=100
allowance_cumulative_fee=300
expiry=110000000
version=1
predecessor_digest=0000000000000000000000000000000000000000000000000000000000000000"""
COVMAN2_DIGEST = ("ead8260b39c819a5a88b491806ed7577779d83389fb9c5"
                  "ba154864d38c1df2cd")

# -- The credential of record (COVCRED1, approver-1-cred-2) --------
COVCRED1_TEXT = """COVCRED1
approver=approver-1
credential_ref=approver-1-cred-2
alg=ed25519
public_key=a3a32a658d54737c2ceb3ffb0831759cfde33144cd9bc26a2210d5655963a369"""
COVCRED1_DIGEST = ("636e699913937acc6301ad3abce320bdcbc850970f78a"
                   "824d842d88f93ead3c8")
CREDENTIAL_PUBLIC_KEY = ("a3a32a658d54737c2ceb3ffb0831759cfde33144cd"
                         "9bc26a2210d5655963a369")
CREDENTIAL_REF = "approver-1-cred-2"

# Custody labels (identifiers) and the filed derivation strings
# the custody fixture derivations consume.
CUSTODY_CREDENTIAL_LABEL = "approver-1-cred-2-fixture"
CREDENTIAL_SEED_DERIVATION = ("COV-FIXTURE-V04 synthetic ed25519 seed "
                              "approver-1-cred-2")
CUSTODY_SIGNING_LABEL = "signing-boundary-1-regular-key"
SIGNING_KEY_DERIVATION = ("COV-FIXTURE-V04-INT synthetic xrpl seed "
                          "signing-boundary-1 regular-key")

# -- Fixture 1's envelope body and transaction chain ---------------
ENVELOPE_BODY_TEXT = """COVAP1
protocol_version=cov/1
principal_id=agent-1
mandate_id=mandate-2
mandate_digest=ead8260b39c819a5a88b491806ed7577779d83389fb9c5ba154864d38c1df2cd
policy_id=policy-2
policy_digest=2c7c66fd711ee2e393f7efcd7de23b1beeb4121306ef9fe104a011bedd4972ed
audience=signing-boundary-1
purpose=payment
tx_id=6cb2cf59962917f95c96f1fe5570b7364b7c7bb6e9e38d934688af12cabb5807
network=xrpl-testnet
source=r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59
signature_mode=regular-key
signing_authority_digest=c47621c081d9da4fef263eff531fb02553702792d3139b46e97c8ee161780c7d
amount=1500000
fee_cap=100
expiry=109300000
nonce=236eb4975b3f0ed4ab1a1693cbf3d1b3
approver=approver-1"""
ENVELOPE_DIGEST = ("7476b99b63e747d910f7d8cdd035f1e614b95a9582dc0d"
                   "1ac020dd9fe4619393")

R1_HEX = ("12000022800000002402793d63201b0683c92061400000000016e360"
          "68400000000000000c7321edbc7f7aee6945229812c94b70cb53b829"
          "171723bf4931d2abc8d17afb5bc4950081145e7b112523f68d2f5e87"
          "9db4eac51c6698a6930483144b4e9c06f24296074f7bc48f92a97916"
          "c6dc5ea9")
R2 = "6cb2cf59962917f95c96f1fe5570b7364b7c7bb6e9e38d934688af12cabb5807"
TXN_SIGNATURE = ("AE33D2ECC1644BCF094917A4407BD74F851FD16627CAF268A6"
                 "6258525383B2FD805E56DE850851EE0B12FFE5E02B7CB94E6"
                 "D02BD3282AECB093EABB4D25A2E01")
R4_HEX = ("12000022800000002402793D63201B0683C92061400000000016E360"
          "68400000000000000C7321EDBC7F7AEE6945229812C94B70CB53B829"
          "171723BF4931D2ABC8D17AFB5BC495007440AE33D2ECC1644BCF0949"
          "17A4407BD74F851FD16627CAF268A66258525383B2FD805E56DE850"
          "851EE0B12FFE5E02B7CB94E6D02BD3282AECB093EABB4D25A2E0181"
          "145E7B112523F68D2F5E879DB4EAC51C6698A6930483144B4E9C06F2"
          "4296074F7BC48F92A97916C6DC5EA9")
R5 = "91759360d653d8fc16b979fba0a1bd47d52afc8517cc7fba738c0fcbe35ad207"

ISSUANCE_LEDGER = 109298500
DECISION_TIP = 109299000
AMOUNT = 1500000
LINEAGE = "mandate-2"
