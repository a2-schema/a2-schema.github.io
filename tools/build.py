#!/usr/bin/env python3
"""Generate the a2-schema SSoT set (v4): GV v0.0.9 + 3 profiles + 3 tiers.

GV is the single source of truth — all def bodies live in GV; profiles/tiers are
pure $ref/selection aggregators. Reads the in-repo GV v0.0.7 + contract v0.1.6,
integrates the signing-primitive closure + biometric/ceremony defs, then adds the
§10 Compliance section (GDPR / EU AI Act / SOC 2 / ISO 27001 / HIPAA / PCI DSS …),
validates, and writes path-aligned artifacts to the repo root (the a2-schema.org
site root): vault/<ver>/schema.json, profiles/<name>/<ver>/schema.json,
tier-configs/<tier>/<ver>/config.json, each + a latest/ alias. File paths mirror
$id URL paths so every $id/$ref resolves on the live domain.

v0.0.9 is purely additive over v0.0.8: every prior def is byte-identical; only new
defs (§10 + ComplianceFrameworkEnum) and new OPTIONAL properties on AIAction /
Instruction / AuditSession are introduced (no existing property is retyped/removed).
"""
import json, re, copy, hashlib, os, glob

# Frozen source schemas live IN THIS REPO under tools/inputs/ (moved out of
# dx-platform 2026-08-24 — owner ruling: the dx-platform copies were deleted;
# this repo is the sole home of the build inputs).
INPUTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "inputs")
# Output root = repo root = the GitHub Pages site root for the a2-schema.org apex
# domain. File paths therefore mirror the $id URL paths (no /schemas/ prefix), so
# every $id / $ref resolves directly once the domain is live.
OUT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DOMAIN = "https://a2-schema.org/"
GV_ID = DOMAIN + "vault/v0.1.0/schema.json"           # vault OUTPUT (v0.1.0 — MINOR over the frozen v0.0.14: A2Envelope identity evidence, see §2f)
GV14_ID = DOMAIN + "vault/v0.0.14/schema.json"        # FROZEN (the Signature profile v0.0.4 is pinned to it) — not rewritten
GV_REF_ID = DOMAIN + "vault/v0.0.10/schema.json"      # profiles STAY pinned to the frozen v0.0.10 for SHARED types (they don't
                                                      # use OperationLog / the doc-level $signatures → zero needless churn; v0.0.10 ⊂ v0.0.13)
SIG_ID = DOMAIN + "profiles/signature/v0.0.3/schema.json"   # FROZEN (the Contract profile v0.1.11 depends on it) — not rewritten
SIG4_ID = DOMAIN + "profiles/signature/v0.0.4/schema.json"  # FROZEN: v0.0.3 + the §4b JWE encryption defs; pinned to GV v0.0.14 — not rewritten
SIG5_ID = DOMAIN + "profiles/signature/v0.1.0/schema.json"  # NEW: v0.0.4 + the identity-evidence defs (§2f); pinned to GV v0.1.0
GV14REF = GV14_ID + "#/$defs/"                        # the Signature profile v0.0.4 $refs GV v0.0.14 (JWE defs are not in v0.0.10)
GV15REF = GV_ID + "#/$defs/"                          # the Signature profile v0.1.0 $refs GV v0.1.0
CT_ID = DOMAIN + "profiles/contract/v0.1.11/schema.json"
COMP_ID = DOMAIN + "profiles/compliance/v0.0.2/schema.json"
TIER_META_ID = DOMAIN + "tier-configs/_meta/v0.1.0/schema.json"   # meta-schema describing tier configs (under tier-configs/)
GVREF = GV_REF_ID + "#/$defs/"                        # profiles $ref the pinned GV (v0.0.10), NOT the new output

gv = json.load(open(f"{INPUTS}/a2_grand_vault_v_00_00_07.schema.json"))
ct = json.load(open(f"{INPUTS}/a2_contract_module_v_00_01_06.schema.json"))
gd, cd = gv["$defs"], ct["$defs"]

# ---- 1. contract signing-primitive closure -------------------------------------
SEEDS = ["Party", "Clause", "ConsentToESign", "USESIGNCompliance", "SignatoryBlock",
         "Redline", "RedlineActionEnum", "PartySignatureStateEnum", "SigningCeremonyEvidence"]
def local_refs(o): return set(re.findall(r'#/\$defs/([A-Za-z0-9_]+)', json.dumps(o)))
closure, stack = set(), list(SEEDS)
while stack:
    n = stack.pop()
    if n in closure or n not in cd: continue
    closure.add(n)
    stack += [r for r in local_refs(cd[n]) if r in cd]

RENAME = {"Party": "ContractParty", "Clause": "ContractClause", "Redline": "RedlineAction"}
def integrate_contract(name):
    body = json.dumps(cd[name])
    # BUG FIX: the contract module was authored with ABSOLUTE refs to a long-gone
    # vault version (…/vault/v0.0.6/schema.json#/$defs/X). Once integrated INTO the
    # vault these must be LOCAL refs. Rewrite any absolute a2-schema vault ref to
    # #/$defs/ (the targets are base types that now live in this GV). Do this BEFORE
    # the RENAME so renamed contract types are also caught.
    body = re.sub(r'https://a2-schema\.org/vault/v[0-9.]+/schema\.json#/\$defs/',
                  '#/$defs/', body)
    for old, new in RENAME.items():
        body = body.replace(f'"#/$defs/{old}"', f'"#/$defs/{new}"')
    return json.loads(body)

# ---- 2. build GV v0.0.8 $defs ---------------------------------------------------
nd = copy.deepcopy(gd)  # start from GV v0.0.7

def add(name, body): nd[name] = body
def section(key, text): nd[key] = {"description": text, "x-a2-section": True}

# §1 SignedAt / SignedBy (prompt lists them as defs; GV had them only as HashChain props)
add("SignedAt", {"type": "string", "format": "date-time", "$comment": "§1 ISO-8601 time a node was signed."})
add("SignedBy", {"type": "string", "$comment": "§1 signer identity (URI/URN)."})

# §4 SignatureBundle
section("_____S4_SIGNATURE_PRIMITIVES_____", "─── §4 Signature Primitives (ML-DSA, RSA, JAdES, Bundle) ───")
add("SignatureBundle", {
    "type": "object", "$comment": "§4. Bundle of parallel signatures (ML-DSA + RSA + handwritten).",
    "x-a2-sign-target": True,
    "properties": {
        "$tag": {"const": "SignatureBundle"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "signatures": {"type": "array", "items": {"oneOf": [
            {"$ref": "#/$defs/BlockSignature"}, {"$ref": "#/$defs/HandwrittenSignature"},
            {"$ref": "#/$defs/BiometricCapture"}]}},
        "primaryAlgorithm": {"$ref": "#/$defs/MLDSAAlgorithmEnum"}},
    "required": ["$tag", "signatures"]})

# §5 Biometric
section("_____S5_BIOMETRIC_____", "─── §5 Biometric (ISO/IEC 19794-7 handwriting + generic) ───")
add("BiometricTypeEnum", {"type": "string", "enum": ["handwriting", "fingerprint", "voiceprint", "facial", "iris", "vein"]})
add("HandwrittenSignature", {
    "type": "object",
    "$comment": "ISO/IEC 19794-7:2021 準拠 手書き署名 — 筆圧・速度・軌跡・傾き全データ。a2-Sign 含む全 DocType で使用可能。",
    "x-a2-sign-target": True, "x-a2-iso-standard": "ISO/IEC 19794-7:2021", "x-a2-level": "L9",
    "properties": {
        "$tag": {"const": "HandwrittenSignature"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "isoStandard": {"type": "string", "const": "ISO/IEC 19794-7:2021"},
        "signerId": {"type": "string"}, "capturedAt": {"type": "string", "format": "date-time"},
        "biometricData": {"type": "object", "properties": {
            "strokes": {"type": "array", "items": {"type": "object", "properties": {
                "points": {"type": "array", "items": {"type": "object", "properties": {
                    "x": {"type": "number"}, "y": {"type": "number"},
                    "t": {"type": "number", "description": "ms from start"},
                    "pressure": {"type": "number", "minimum": 0, "maximum": 1},
                    "tiltX": {"type": "number"}, "tiltY": {"type": "number"},
                    "azimuth": {"type": "number"}, "altitude": {"type": "number"}},
                    "required": ["x", "y", "t"]}},
                "startTime": {"type": "string", "format": "date-time"},
                "endTime": {"type": "string", "format": "date-time"}}}},
            "totalDuration": {"type": "number"}, "avgVelocity": {"type": "number"},
            "maxVelocity": {"type": "number"}, "avgPressure": {"type": "number"},
            "strokeCount": {"type": "integer"}}},
        "deviceInfo": {"type": "object", "properties": {
            "deviceModel": {"type": "string"}, "manufacturer": {"type": "string"},
            "samplingRate": {"type": "number"}, "pressureLevels": {"type": "integer"},
            "spatialResolution": {"type": "string"}, "calibrationDate": {"type": "string", "format": "date-time"}}},
        "renderedImage": {"type": "object", "properties": {
            "format": {"enum": ["png", "svg"]}, "data": {"type": "string", "contentEncoding": "base64"},
            "width": {"type": "integer"}, "height": {"type": "integer"}}},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}, "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id", "isoStandard", "signerId", "capturedAt", "biometricData"]})
add("BiometricCapture", {
    "type": "object", "$comment": "§5. Generic biometric capture.",
    "properties": {
        "$tag": {"const": "BiometricCapture"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "captureType": {"$ref": "#/$defs/BiometricTypeEnum"}, "isoStandard": {"type": "string"},
        "capturedAt": {"type": "string", "format": "date-time"},
        "data": {"type": "string", "contentEncoding": "base64"},
        "qualityScore": {"type": "number", "minimum": 0, "maximum": 1},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}},
    "required": ["$tag", "captureType"]})

# §6 SigningCeremony
section("_____S6_SIGNING_CEREMONY_____", "─── §6 SigningCeremony (generic, all DocTypes) ───")
add("IALLevel", {"type": "string", "enum": ["IAL1", "IAL2", "IAL3"]})
add("AALLevel", {"type": "string", "enum": ["AAL1", "AAL2", "AAL3"]})
add("FALLevel", {"type": "string", "enum": ["FAL1", "FAL2", "FAL3"]})
add("CeremonyTypeEnum", {"type": "string", "enum": ["contract", "consent", "authorization",
    "attestation", "delegation", "will", "medical-consent", "regulatory-filing"]})
add("CeremonyParticipant", {"type": "object", "properties": {
    "actorId": {"type": "string"}, "role": {"type": "string"},
    "signedAt": {"$ref": "#/$defs/SignedAt"}, "ialLevel": {"$ref": "#/$defs/IALLevel"},
    "aalLevel": {"$ref": "#/$defs/AALLevel"}, "falLevel": {"$ref": "#/$defs/FALLevel"}}})
add("SigningCeremony", {
    "type": "object", "$comment": "§6. 汎用署名儀式 — 全 DocType で再利用可能。",
    "x-a2-sign-target": True, "x-a2-level": "L8",
    "properties": {
        "$tag": {"const": "SigningCeremony"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "ceremonyType": {"$ref": "#/$defs/CeremonyTypeEnum"},
        "participants": {"type": "array", "items": {"$ref": "#/$defs/CeremonyParticipant"}},
        "startedAt": {"type": "string", "format": "date-time"},
        "completedAt": {"type": "string", "format": "date-time"},
        "location": {"type": "object", "properties": {
            "ipAddress": {"type": "string"}, "geolocation": {"type": "string"}, "deviceInfo": {"type": "string"}}},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}, "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id", "ceremonyType", "participants"]})

# §8 Contract Primitives — GV-lean FIX (2026-06-25): contract-DOMAIN defs do NOT live in
# GV (they bloated the "lean SSoT" — owner ruling). They are now body-owned by the Contract
# PROFILE, mirroring the §10 compliance pattern. We build the RAW bodies here (closure
# renamed + the two contract-ceremony wrappers, with local #/$defs refs) and place them into
# the contract profile below — refs to GV-resident SHARED types are rewritten to absolute GV
# refs there; contract-internal refs stay local. NOTHING contract is added to GV (`nd`).
_CT_OWNED_RAW = {RENAME.get(name, name): integrate_contract(name) for name in sorted(closure)}
_CT_OWNED_RAW["ContractSigningCeremony"] = {
    "type": "object", "$comment": "§8. Contract signing ceremony — extends SigningCeremony.",
    "allOf": [{"$ref": "#/$defs/SigningCeremony"}],
    "properties": {
        "$tag": {"const": "ContractSigningCeremony"}, "contractId": {"type": "string"},
        "jurisdiction": {"type": "string"},
        "applicableLaw": {"type": "string", "enum": ["US ESIGN", "JP 電子署名法", "EU eIDAS", "UNCITRAL"]},
        "esIgnConsent": {"$ref": "#/$defs/ConsentToESign"}}}
_CT_OWNED_RAW["HandwrittenContractSignature"] = {
    "type": "object", "$comment": "§8. Contract wrapper around HandwrittenSignature.",
    "properties": {
        "$tag": {"const": "HandwrittenContractSignature"},
        "handwriting": {"$ref": "#/$defs/HandwrittenSignature"},
        "clauseId": {"type": "string"}, "agreementText": {"type": "string"}}}

# §9 reserved
section("_____S9_FUTURE_DOC_TYPES_____", "─── §9 Reserved for future modules (Medical, Robot, Life …) ───")

# ---- 2b. §3 AI-Audit extensions (PURELY ADDITIVE; no existing property retyped) --
# AIAction already carries humanOverride(bool)/failureReason(str)/humanOverrideBy/At
# plus `unevaluatedProperties:false` + `dependentRequired`. To stay backward
# compatible we ADD new optional properties only (the rich EU-AI-Act human-oversight
# object lives under the new name `humanOversight`, leaving the existing boolean flag
# intact). Every added key is registered in `properties` so `unevaluatedProperties`
# stays satisfiable.
aia = nd["AIAction"]["properties"]
aia["modelName"]    = {"type": "string", "description": "推論モデル名。EU AI Act 透明性。"}
aia["provider"]     = {"type": "string", "description": "モデル提供者。"}
aia["deploymentId"] = {"type": "string", "description": "デプロイ識別子。再現性検証。"}
aia["riskLevel"]    = {"$comment": "EU AI Act リスク分類 ⭐ NEW",
    "enum": ["minimal", "limited", "high", "unacceptable"]}
aia["explainability"] = {"type": "object", "$comment": "EU AI Act Art.13 透明性 ⭐ NEW",
    "properties": {
        "method": {"enum": ["SHAP", "LIME", "attention", "rule-based", "other"]},
        "factors": {"type": "array", "items": {"type": "object", "properties": {
            "feature": {"type": "string"}, "importance": {"type": "number"},
            "direction": {"enum": ["positive", "negative"]}}}},
        "humanReadableExplanation": {"type": "string"}}}
aia["humanOversight"] = {"type": "object",
    "$comment": "EU AI Act Art.14 人的監督の詳細 ⭐ NEW (既存 humanOverride boolean を補完)。",
    "properties": {
        "required": {"type": "boolean"}, "performed": {"type": "boolean"},
        "approverId": {"type": "string"}, "approverIalLevel": {"$ref": "#/$defs/IALLevel"},
        "approvedAt": {"type": "string", "format": "date-time"},
        "decision": {"enum": ["approved", "rejected", "modified"]},
        "modifications": {"type": "object"}, "reasoning": {"type": "string"}}}
aia["dataLineage"] = {"type": "object", "$comment": "入力データ出所追跡 ⭐ NEW",
    "properties": {"sources": {"type": "array", "items": {"type": "object", "properties": {
        "dataId": {"type": "string"},
        "sourceType": {"enum": ["user-input", "database", "external-api", "training-data"]},
        "collectedAt": {"type": "string", "format": "date-time"},
        "consentReceiptId": {"type": "string"}}}}}}

# Instruction: add GDPR legal-basis + IAL + purpose/constraints (new optional props).
ins = nd["Instruction"]["properties"]
ins["issuerIalLevel"] = {"$ref": "#/$defs/IALLevel", "$comment": "⭐ NEW 発行者 IAL。"}
ins["purpose"]        = {"type": "string", "$comment": "⭐ NEW 処理目的。"}
ins["constraints"]    = {"type": "array", "items": {"type": "string"}, "$comment": "⭐ NEW 制約。"}
ins["consentBasis"]   = {"$comment": "⭐ NEW GDPR Art.6 法的根拠",
    "enum": ["consent", "contract", "legal_obligation", "vital_interests",
             "public_task", "legitimate_interests"]}

# AuditSession: widen sessionType with "compliance" + add complianceFrameworks.
ases = nd["AuditSession"]["properties"]
if "compliance" not in ases["sessionType"]["enum"]:
    ases["sessionType"]["enum"].append("compliance")
ases["complianceFrameworks"] = {"type": "array",
    "items": {"$ref": "#/$defs/ComplianceFrameworkEnum"},
    "$comment": "⭐ NEW このセッションに適用される Compliance フレームワーク。"}

# ---- 2b'. §3 Operation Audit — universal per-operation log (NEW in GV v0.0.11) ---
# The SHARED audit primitive every a2 app reuses: ONE application operation by one
# actor, with its identity assurance (IAL/AAL/FAL) and result. Signable + hash-
# chained → tamper-evident, verifiable later. This is what lets a deployment claim
# "every operation is recorded and can be verified afterwards". `operation` is a
# FREE STRING (app-defined) on purpose — an enum would force a GV bump per new
# action (update-hell). GV-lean: it's a universal type, so it belongs in GV (not a
# domain profile). PURELY ADDITIVE over v0.0.10.
section("_____S3_OPERATION_AUDIT_____", "─── §3 Operation Audit (universal per-operation log) ───")
add("OperationLog", {
    "type": "object",
    "$comment": "§3. Universal operation-audit record (GV v0.0.11): one application operation by one actor, "
                "with identity assurance (IAL/AAL/FAL) and result. Signable + hash-chained → tamper-evident, "
                "verifiable later. Reused by every a2 app (sign/verify/view/grant/revoke/login…).",
    "x-a2-sign-target": True, "x-a2-level": "L3",
    "properties": {
        "$tag": {"const": "OperationLog"},
        "id": {"$ref": "#/$defs/NodeIdType"},
        "operation": {"type": "string",
            "$comment": "what was done (app-defined free string; e.g. sign, verify, view, create, update, "
                        "delete, grant, revoke, login, logout, export, configure)"},
        "actorId": {"type": "string", "$comment": "who performed it (subject/email/uid URI)"},
        "onBehalfOf": {"type": "string", "$comment": "delegation/agency: the principal the actor acted for"},
        "resourceId": {"type": "string", "$comment": "the document / PoA / record operated on"},
        "result": {"enum": ["success", "failure", "denied"]},
        "reason": {"type": "string", "$comment": "failure/denial reason"},
        "ialLevel": {"$ref": "#/$defs/IALLevel"},
        "aalLevel": {"$ref": "#/$defs/AALLevel"},
        "falLevel": {"$ref": "#/$defs/FALLevel"},
        "ipAddress": {"type": "string"},
        "userAgent": {"type": "string"},
        "timestamp": {"type": "string", "format": "date-time"},
        "$signature": {"$ref": "#/$defs/SignatureBundle"},
        "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id", "operation", "timestamp"]})

# ---- 2c. §10 Compliance (NEW defs) ----------------------------------------------
section("_____S10_COMPLIANCE_____",
    "─── §10 Compliance: GDPR / EU AI Act / SOC 2 / ISO 27001 / HIPAA / PCI DSS / ESG ───")

add("ComplianceFrameworkEnum", {"$comment": "§10. 対応 Compliance フレームワーク。", "enum": [
    "SOC2_TSC", "ISO27001_AnnexA", "ISO27017", "ISO27018", "GDPR", "CCPA", "JP_PIPA",
    "EU_AI_Act", "NIST_AI_RMF", "HIPAA", "PCI_DSS", "NIST_800_53", "NIST_CSF", "FedRAMP",
    "FISC", "JP_3SHO_2GL", "ESG", "TCFD", "CSDDD", "NIS2", "JP_DENSHO", "JP_INVOICE"]})

add("ConsentReceipt", {
    "type": "object",
    "$comment": "§10. GDPR / CCPA / 個人情報保護法 / ESIGN 同意記録。Kantara Consent Receipt v1.1 準拠。",
    "x-a2-sign-target": True, "x-a2-level": "L8",
    "properties": {
        "$tag": {"const": "ConsentReceipt"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "version": {"type": "string", "default": "1.1.0"},
        "receiptType": {"enum": ["data-processing", "esign-disclosure", "marketing",
            "cookie", "biometric", "ai-processing", "third-party-sharing"]},
        "dataSubject": {"type": "object", "properties": {
            "subjectId": {"type": "string"}, "verificationMethod": {"type": "string"},
            "ialLevel": {"$ref": "#/$defs/IALLevel"}}},
        "dataController": {"type": "object", "properties": {
            "organizationId": {"type": "string"}, "name": {"type": "string"},
            "contactEmail": {"type": "string", "format": "email"}, "jurisdiction": {"type": "string"}}},
        "purposes": {"type": "array", "items": {"type": "object", "properties": {
            "purposeCode": {"type": "string"}, "purposeDescription": {"type": "string"},
            "legalBasis": {"enum": ["consent", "contract", "legal_obligation",
                "vital_interests", "public_task", "legitimate_interests"]},
            "retentionPeriod": {"type": "string", "description": "ISO 8601 duration (e.g., P1Y, P30D)"}}}},
        "dataCategories": {"type": "array", "items": {"type": "string"}},
        "thirdPartySharing": {"type": "array", "items": {"type": "object", "properties": {
            "recipientName": {"type": "string"}, "jurisdiction": {"type": "string"},
            "purpose": {"type": "string"}}}},
        "rights": {"type": "array", "items": {
            "enum": ["access", "rectification", "erasure", "portability", "object", "withdraw"]}},
        "withdrawalMethod": {"type": "object", "properties": {
            "url": {"type": "string", "format": "uri"},
            "email": {"type": "string", "format": "email"}, "phone": {"type": "string"}}},
        "consentGivenAt": {"type": "string", "format": "date-time"},
        "consentValidUntil": {"type": "string", "format": "date-time"},
        "consentMethod": {"enum": ["explicit-checkbox", "explicit-signature", "implicit", "biometric"]},
        "evidenceUri": {"type": "string", "format": "uri"},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}, "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id", "receiptType", "dataSubject", "dataController", "purposes", "consentGivenAt"]})

# GV-lean (decision 2026-06-18): the §10 compliance-DOMAIN entity defs do NOT live in GV — they
# live in the compliance PROFILE (body-owning). Only ConsentReceipt + ComplianceFrameworkEnum stay
# in GV as SHARED types (ConsentReceipt is reused by contract; ComplianceFrameworkEnum by the core
# AuditSession). The bodies below use local #/$defs refs; they are rewritten to absolute GV refs when
# placed in the compliance profile (none reference each other — all refs are to GV-resident shared types).
COMPLIANCE_PROFILE_DEFS = {
  "ComplianceLog": {
    "type": "object",
    "$comment": "§10. 汎用 Compliance 統制実施ログ。SOC 2 / ISO 27001 / HIPAA / PCI DSS の自動証拠収集。",
    "x-a2-sign-target": True, "x-a2-level": "L7",
    "properties": {
        "$tag": {"const": "ComplianceLog"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "controlIds": {"type": "array", "items": {"type": "string"},
            "description": "適用統制ID (例: SOC2.CC6.1, ISO27001.A.9.1, GDPR.Art32)"},
        "framework": {"type": "array", "items": {"$ref": "#/$defs/ComplianceFrameworkEnum"}},
        "controlType": {"enum": ["preventive", "detective", "corrective", "compensating"]},
        "evidence": {"type": "object", "description": "統制実施の証拠データ (フリーフォーム)"},
        "result": {"enum": ["compliant", "non-compliant", "partial", "not-applicable"]},
        "severity": {"enum": ["info", "low", "medium", "high", "critical"]},
        "collectionMethod": {"enum": ["automatic", "semi-automatic", "manual"]},
        "remediationActions": {"type": "array", "items": {"type": "object", "properties": {
            "action": {"type": "string"}, "performedAt": {"type": "string", "format": "date-time"},
            "performerId": {"type": "string"}, "result": {"type": "string"}}}},
        "timestamp": {"type": "string", "format": "date-time"},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}, "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id", "controlIds", "framework", "timestamp"]},
  "DataLineage": {
    "type": "object", "$comment": "§10. データ出所追跡。GDPR / EU AI Act 対応。",
    "x-a2-level": "L7",
    "properties": {
        "$tag": {"const": "DataLineage"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "dataId": {"type": "string"},
        "sources": {"type": "array", "items": {"type": "object", "properties": {
            "sourceType": {"enum": ["user-input", "database", "external-api",
                "training-data", "ai-generated", "third-party"]},
            "sourceId": {"type": "string"}, "collectedAt": {"type": "string", "format": "date-time"},
            "consentReceiptId": {"type": "string"},
            "transformations": {"type": "array", "items": {"type": "string"}}}}},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}, "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id"]},
  "PIIDetection": {
    "type": "object", "$comment": "§10. 個人情報 (PII) 検出記録。GDPR / 個人情報保護法対応。",
    "x-a2-level": "L7",
    "properties": {
        "$tag": {"const": "PIIDetection"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "documentId": {"type": "string"},
        "detections": {"type": "array", "items": {"type": "object", "properties": {
            "piiType": {"enum": ["name", "email", "phone", "address", "national-id",
                "passport", "drivers-license", "credit-card", "bank-account",
                "health-data", "biometric", "genetic", "location", "ip-address"]},
            "location": {"type": "string", "description": "Document path or coordinates"},
            "confidence": {"$ref": "#/$defs/ConfidenceType"},
            "maskingApplied": {"type": "boolean"}}}},
        "detectedAt": {"type": "string", "format": "date-time"},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}},
    "required": ["$tag", "id"]},
  "DataSubjectRequest": {
    "type": "object", "$comment": "§10. データ主体権利行使要求 (GDPR Art 15-22)。RTBF 対応。",
    "x-a2-sign-target": True, "x-a2-level": "L7",
    "properties": {
        "$tag": {"const": "DataSubjectRequest"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "requestType": {"enum": ["access", "rectification", "erasure", "restrict",
            "portability", "object"]},
        "subjectId": {"type": "string"}, "verificationMethod": {"type": "string"},
        "ialLevel": {"$ref": "#/$defs/IALLevel"},
        "requestedAt": {"type": "string", "format": "date-time"},
        "responseDeadline": {"type": "string", "format": "date-time", "description": "GDPR 1ヶ月以内"},
        "status": {"enum": ["pending", "in-progress", "completed", "rejected", "extended"]},
        "completedAt": {"type": "string", "format": "date-time"},
        "rejectionReason": {"type": "string"},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}, "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id", "requestType", "subjectId"]},
  "IncidentReport": {
    "type": "object",
    "$comment": "§10. セキュリティインシデント記録。NIS2 24h通報 / GDPR Art 33 (72h通報) 対応。",
    "x-a2-sign-target": True, "x-a2-level": "L7",
    "properties": {
        "$tag": {"const": "IncidentReport"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "incidentType": {"enum": ["data-breach", "system-compromise", "ddos",
            "ransomware", "insider-threat", "other"]},
        "severity": {"enum": ["low", "medium", "high", "critical"]},
        "detectedAt": {"type": "string", "format": "date-time"},
        "discoveredAt": {"type": "string", "format": "date-time"},
        "containedAt": {"type": "string", "format": "date-time"},
        "affectedDataSubjects": {"type": "integer"},
        "affectedDataTypes": {"type": "array", "items": {"type": "string"}},
        "notifications": {"type": "array", "items": {"type": "object", "properties": {
            "recipient": {"enum": ["authority", "data-subjects", "public"]},
            "sentAt": {"type": "string", "format": "date-time"}, "method": {"type": "string"}}}},
        "remediation": {"type": "string"},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}, "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id", "incidentType", "severity"]},
  "AccessControlEvent": {
    "type": "object", "$comment": "§10. アクセス制御イベント。SOC 2 CC6.x / ISO 27001 A.9.x 対応。",
    "x-a2-level": "L7",
    "properties": {
        "$tag": {"const": "AccessControlEvent"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "eventType": {"enum": ["login-success", "login-failure", "logout", "session-timeout",
            "permission-granted", "permission-denied", "role-assigned", "role-revoked",
            "privilege-escalation", "data-access", "data-modification", "data-deletion"]},
        "actorId": {"type": "string"}, "resourceId": {"type": "string"},
        "ialLevel": {"$ref": "#/$defs/IALLevel"}, "aalLevel": {"$ref": "#/$defs/AALLevel"},
        "ipAddress": {"type": "string"}, "userAgent": {"type": "string"},
        "deviceFingerprint": {"type": "string"}, "geolocation": {"type": "string"},
        "result": {"enum": ["allowed", "denied", "error"]},
        "denialReason": {"type": "string"},
        "timestamp": {"type": "string", "format": "date-time"},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}, "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id", "eventType", "timestamp"]},
  "GovernanceAttestation": {
    "type": "object", "$comment": "§10. ガバナンス・ESG 証明。TCFD / CSDDD / 上場企業ESG開示対応。",
    "x-a2-sign-target": True, "x-a2-level": "L8",
    "properties": {
        "$tag": {"const": "GovernanceAttestation"}, "id": {"$ref": "#/$defs/NodeIdType"},
        "attestationType": {"enum": ["esg", "tcfd", "csddd", "csr", "human-rights-dd"]},
        "reportingPeriod": {"type": "object", "properties": {
            "start": {"type": "string", "format": "date"}, "end": {"type": "string", "format": "date"}}},
        "metrics": {"type": "object"},
        "attestor": {"type": "object", "properties": {
            "organizationId": {"type": "string"}, "officerName": {"type": "string"},
            "ialLevel": {"$ref": "#/$defs/IALLevel"}}},
        "attestedAt": {"type": "string", "format": "date-time"},
        "$signature": {"$ref": "#/$defs/SignatureBundle"}, "$hashChain": {"$ref": "#/$defs/HashChain"}},
    "required": ["$tag", "id", "attestationType"]},
}

# ---- 2d. LOSSLESS extraction (BINDING — docs/schema-architecture.md §A.1.1) ------
# v0.0.13 = the FROZEN v0.0.12 with ONLY the contract DOMAIN defs relocated to the
# Contract profile. We derive from v0.0.12 (NOT the drifted source build above) so every
# SHARED def is byte-identical and the only change is the contract relocation — no
# unrelated drift (e.g. the SignatureAlgorithmType tightening) rides in this patch.
# Composed (this GV + Contract profile) then reproduces v0.0.12 byte-for-byte; the gate is
# tools/composed_lossless_test.py.
_V12 = json.load(open(os.path.join(OUT, "vault/v0.0.12/schema.json"), encoding="utf-8"))["$defs"]
_CONTRACT_NAMES = set(_CT_OWNED_RAW)                 # the §8 contract closure + ceremony wrappers
_S8_MARKER = "_____S8_CONTRACT_PRIMITIVES_____"
# GV0.0.13 $defs = v0.0.12 SHARED defs only (byte-identical; contract + §8 marker removed)
nd = {k: v for k, v in _V12.items() if k not in _CONTRACT_NAMES and k != _S8_MARKER}

# ---- 2e. v0.0.14 = the FROZEN v0.0.13 + §4b JWE encryption primitives (PURELY ADDITIVE) --
# Every v0.0.13 def stays byte-identical (read from the frozen file); only NEW defs are added.
# ⚖ owner 2026-09-27「Aでやれ」: a document stored encrypted (a2-vault paid storage, a2-sign …)
# uses ONE shared JOSE type — the sibling of BlockSignature (JWS). A signed a2 JSON (JWS/JAdES)
# is encrypted whole as a JWE, so its signatures stay verifiable after decryption.
_V13 = json.load(open(os.path.join(OUT, "vault/v0.0.13/schema.json"), encoding="utf-8"))["$defs"]
assert nd == _V13, "v0.0.13 derivation drifted — the frozen v0.0.13 file must equal the derived defs"
nd = dict(_V13)
_B64U = "^[A-Za-z0-9\\-_]*$"
JWE_DEFS = {
    "_____S4B_ENCRYPTION_PRIMITIVES_____": {"description": "─── §4b Encryption Primitives (JWE — RFC 7516 / RFC 7518) ───", "x-a2-section": True},
    "JWEKeyManagementAlgEnum": {
        "type": "string",
        "enum": ["RSA-OAEP-256", "ECDH-ES+A256KW", "A256KW", "dir"],
        "description": "JWE key management algorithm ('alg', RFC 7518 §4). RSA-OAEP-256: the content encryption key is wrapped with the public key of an RSA-OAEP (SHA-256) asymmetric-decrypt key and unwrapped by that key's holder (e.g. Cloud KMS or AWS KMS) — the private key never leaves the KMS. 'dir': no encrypted_key (a shared symmetric key is used directly as the content encryption key).",
        "x-ietf": "RFC 7518 §4"},
    "JWEContentEncryptionAlgEnum": {
        "type": "string",
        "enum": ["A256GCM"],
        "description": "JWE content encryption algorithm ('enc', RFC 7518 §5.3). A256GCM = AES-256-GCM, the a2-schema standard. A new random content encryption key is generated for every encryption.",
        "x-ietf": "RFC 7518 §5.3"},
    "JWEProtectedHeaderDecoded": {
        "type": "object",
        "description": "JWE Protected Header — decoded form for schema validation and AI readability (the 'protected' member of JWEFlattenedJSON is base64url(UTF-8(JSON))). Not encrypted, but integrity-protected (it is the AAD of the content encryption): tools can read which algorithm and which key-encryption key apply without decrypting the content.",
        "properties": {
            "alg": {"$ref": "#/$defs/JWEKeyManagementAlgEnum", "description": "REQUIRED. Key management algorithm."},
            "enc": {"$ref": "#/$defs/JWEContentEncryptionAlgEnum", "description": "REQUIRED. Content encryption algorithm."},
            "kid": {"type": "string", "description": "Identifier of the key-encryption key that wrapped the content encryption key (e.g. a Cloud KMS key version resource name or an AWS KMS key ARN). Moving the key-encryption key to another KMS changes only this value; the ciphertext format is unchanged."},
            "typ": {"type": "string", "description": "Media type of the complete JWE.", "examples": ["JOSE+JSON"]},
            "cty": {"type": "string", "description": "Content type of the plaintext. 'application/a2-schema' when the plaintext is an a2-schema document (e.g. a signed A2Envelope).", "default": "application/a2-schema"}},
        "required": ["alg", "enc"],
        "x-ietf": "RFC 7516 §4"},
    "JWEFlattenedJSON": {
        "type": "object",
        "description": "Flattened JWE JSON Serialization (RFC 7516 §7.2.2). Encrypts one whole a2-schema JSON document — typically a signed A2Envelope, so the JWS/JAdES signatures inside remain verifiable after decryption. Envelope encryption: one random content encryption key per encryption, wrapped by the key-encryption key named in the protected header 'kid' and carried in 'encrypted_key'. Additional members, if present and not understood, MUST be ignored (RFC 7516 §7.2.1).",
        "properties": {
            "protected": {"type": "string", "pattern": _B64U, "description": "REQUIRED. Base64url-encoded JWE Protected Header (RFC 7516 §4). Decoded form: JWEProtectedHeaderDecoded."},
            "_protectedDecoded": {"$ref": "#/$defs/JWEProtectedHeaderDecoded", "description": "NON-NORMATIVE. Human-readable decoded form of 'protected'. Provided for AI readability and debugging; NOT used in decryption — derived from 'protected'."},
            "header": {"type": "object", "description": "Per-recipient JWE Unprotected Header (RFC 7516 §7.2.1). Not integrity-protected."},
            "encrypted_key": {"type": "string", "pattern": _B64U, "description": "Base64url-encoded JWE Encrypted Key = the content encryption key wrapped by the key-encryption key. REQUIRED unless alg is 'dir' (then absent)."},
            "iv": {"type": "string", "pattern": _B64U, "description": "REQUIRED. Base64url-encoded JWE Initialization Vector (96 bits for A256GCM)."},
            "ciphertext": {"type": "string", "pattern": _B64U, "description": "REQUIRED. Base64url-encoded JWE Ciphertext."},
            "tag": {"type": "string", "pattern": _B64U, "description": "REQUIRED. Base64url-encoded JWE Authentication Tag."},
            "aad": {"type": "string", "pattern": _B64U, "description": "Base64url-encoded JWE AAD (additional authenticated data), when used."}},
        "required": ["protected", "iv", "ciphertext", "tag"],
        "x-ietf": "RFC 7516 §7.2.2"},
}
for _k in JWE_DEFS:
    assert _k not in nd, f"{_k} already exists in v0.0.13 — v0.0.14 must be purely additive"
nd.update(JWE_DEFS)

# ---- 2f. v0.1.0 = the FROZEN v0.0.14 + identity evidence on the A2Envelope (MINOR) ------
# ⚖ owner 2026-10-19 (dx-platform a2-sign 分岐表 87)「JSON に入れるなら JSON Schema を変えなくてよいのか」
# 「すでにあるのであれば No Fork になるようよく確認して Schema 変更せよ。マイナーバージョンを上げて管理せよ」。
# What a2-sign has been writing into A2Envelope since 2026-08 that NO version described:
#   A2Envelope.handwrittenSignatures[]   — per-signer handwriting (ISO/IEC 19794-7). The TYPE already exists in GV
#                                           (HandwrittenSignature, §5) — REUSED, not re-declared (No Fork).
#   A2Envelope.identityEvidencePhotos[]  — per-signer ID-document photos + the face check (AWS Rekognition Face Liveness +
#                                           CompareFaces: names, pass lines, actual scores). No existing def covers this:
#                                           BiometricCapture (§5) is a capture (one blob, 0..1 quality), the Contract profile's
#                                           SigningCeremonyEvidence.identityVerification is a per-SignatoryBlock summary (method/provider/result)
#                                           and lives in a PROFILE (GV cannot $ref a profile). So three NEW shared defs are added here.
# HandwrittenSignature is WIDENED (not re-typed): isoStandard const "…:2021" → enum {2014, 2021} (a2-sign's encoder emits the
# 2014 Full format and says so), + optional conformanceTested / biometricData.iso19794_7 / strokes[].pointerType that a2-sign writes.
# Everything else in v0.0.14 stays byte-identical (asserted below). MINOR (not PATCH) because one existing def's body changes.
_V14 = json.load(open(os.path.join(OUT, "vault/v0.0.14/schema.json"), encoding="utf-8"))["$defs"]
assert nd == _V14, "v0.0.14 derivation drifted — the frozen v0.0.14 file must equal the derived defs"
nd = dict(_V14)
_HW = copy.deepcopy(nd["HandwrittenSignature"])
assert _HW["properties"]["isoStandard"] == {"type": "string", "const": "ISO/IEC 19794-7:2021"}
_HW["properties"]["isoStandard"] = {"type": "string", "enum": ["ISO/IEC 19794-7:2014", "ISO/IEC 19794-7:2021"],
    "description": "Edition of ISO/IEC 19794-7 the biometricData / iso19794_7 record follows."}
_HW["properties"]["conformanceTested"] = {"type": "boolean",
    "description": "Whether an ISO/IEC 19794-7 conformance test (Annex A / ISO/IEC 29109-7) was run on this record. false = format followed, not certified."}
_HW["properties"]["biometricData"]["properties"]["iso19794_7"] = {
    "type": "object", "description": "The encoded ISO/IEC 19794-7 record (binary, base64) alongside the raw stroke JSON.",
    "properties": {
        "format": {"type": "string", "enum": ["iso19794-7:2014-full"]},
        "conformanceTested": {"type": "boolean"},
        "encoding": {"type": "string", "enum": ["base64"]},
        "data": {"type": "string", "contentEncoding": "base64"}},
    "required": ["format", "encoding", "data"]}
_HW["properties"]["biometricData"]["properties"]["strokes"]["items"]["properties"]["pointerType"] = {
    "type": "string", "description": "Pointer Events pointerType of the stroke: pen / touch / mouse."}
nd["HandwrittenSignature"] = _HW
IDENTITY_DEFS = {
    "_____S5B_IDENTITY_EVIDENCE_____": {"description": "─── §5b Identity Evidence (ID-document photos + face check, carried in the signed A2Envelope) ───", "x-a2-section": True},
    "FaceCheckPart": {
        "type": "object",
        "description": "One component of a face check: the service used (name, with its conformance in parentheses), the actual score it returned, and the pass line applied.",
        "properties": {
            "name": {"type": "string", "description": "e.g. 'AWS Rekognition Face Liveness（iBeta による ISO/IEC 30107-3 PAD Level 1・2 の適合試験に合格）'."},
            "score": {"type": ["number", "null"], "description": "Score the service returned (service scale, e.g. 0–100)."},
            "min": {"type": "number", "description": "Pass line applied to score (score >= min passed)."}},
        "required": ["name", "min"]},
    "FaceCheck": {
        "type": "object",
        "description": "Result of the face check bound to an ID-document photo: the person is live and present (liveness) and matches the face on the ID document (match). Recorded only when passed; scores/pass lines are kept so a reader of the signed document can see what was used and how it scored.",
        "properties": {
            "sessionId": {"type": "string", "description": "Liveness session id at the service."},
            "checkedAt": {"type": "string", "format": "date-time"},
            "method": {"type": "string", "description": "Human-readable summary of the services used (liveness name + match name)."},
            "liveness": {"$ref": "#/$defs/FaceCheckPart"},
            "match": {"$ref": "#/$defs/FaceCheckPart"}},
        "required": ["sessionId", "checkedAt", "method"]},
    "IdentityEvidencePhoto": {
        "type": "object",
        "description": "A photo attached to the signed document as identity evidence for ONE signer (signerId = $signatures[].signer.email): an ID-document photo, optionally with its FaceCheck. The signer's own face photo is NOT stored in the document (kind 'face' is reserved and should not be used by services that check liveness online).",
        "properties": {
            "kind": {"type": "string", "enum": ["id-doc", "face"]},
            "signerId": {"type": "string"},
            "label": {"type": "string", "description": "e.g. '身分証 1 点目'."},
            "imageData": {"type": "string", "description": "data: URL (image/jpeg) — the whole frame the signer saw in the capture window."},
            "capturedAt": {"type": "string", "format": "date-time"},
            "faceCheck": {"$ref": "#/$defs/FaceCheck"}},
        "required": ["kind", "signerId", "imageData", "capturedAt"]},
}
for _k in IDENTITY_DEFS:
    assert _k not in nd, f"{_k} already exists in v0.0.14 — v0.1.0 must only add new defs (plus the HandwrittenSignature widening)"
nd.update(IDENTITY_DEFS)
_ENV = copy.deepcopy(nd["A2Envelope"])
for _k in ("handwrittenSignatures", "identityEvidencePhotos"):
    assert _k not in _ENV["properties"]
_ENV["properties"]["handwrittenSignatures"] = {
    "type": "array", "items": {"$ref": "#/$defs/HandwrittenSignature"},
    "description": "Per-signer handwritten signatures (ISO/IEC 19794-7 time series) sealed with the document; signerId pairs with $signatures[].signer.email. Informative like $signatures[].signer: each BlockSignature covers the canonical body; the signing service records which handwriting belongs to which signer."}
_ENV["properties"]["identityEvidencePhotos"] = {
    "type": "array", "items": {"$ref": "#/$defs/IdentityEvidencePhoto"},
    "description": "Per-signer identity evidence (ID-document photos with their face check) sealed with the document."}
nd["A2Envelope"] = _ENV
_CHANGED_FROM_V14 = sorted(k for k in _V14 if nd[k] != _V14[k])
assert _CHANGED_FROM_V14 == ["A2Envelope", "HandwrittenSignature"], _CHANGED_FROM_V14
assert all(k in nd for k in _V14)

# ---- 3. GV v0.0.14 document -----------------------------------------------------
gv8 = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": GV_ID,
    "title": "Grand Vault v0.1.0 — lean SSoT (shared types only)",
    "version": "0.1.0",
    "description": "Lean SSoT of SHARED/universal types. v0.1.0 (MINOR over v0.0.14): the signed A2Envelope now DESCRIBES the identity evidence a signing service seals with it — A2Envelope.handwrittenSignatures[] (reuses HandwrittenSignature) and A2Envelope.identityEvidencePhotos[] (new §5b IdentityEvidencePhoto → FaceCheck → FaceCheckPart: ID-document photos with the face check's services, pass lines and scores). HandwrittenSignature is widened (isoStandard enum 2014|2021, + conformanceTested, biometricData.iso19794_7, strokes[].pointerType); every other v0.0.14 def is byte-identical. v0.0.14 (PURELY ADDITIVE over v0.0.13): adds the §4b JWE encryption primitives (RFC 7516 / RFC 7518) — JWEFlattenedJSON, JWEProtectedHeaderDecoded, JWEKeyManagementAlgEnum, JWEContentEncryptionAlgEnum — the shared JOSE sibling of BlockSignature (JWS), for storing a whole (signed) a2-schema document encrypted; every v0.0.13 def is byte-identical. v0.0.13 (patch over v0.0.12) — GV-lean FIX: the §8 Contract PRIMITIVES (ContractParty/ContractClause/PartyAddress/PartyContact/PartyIdentifier/PartyRoleEnum/PartyTypeEnum/PartySignatureStateEnum/SignatoryBlock/ClauseTypeEnum/ConsentToESign/USESIGNCompliance/RedlineAction/RedlineActionEnum/SigningCeremonyEvidence/ContractSigningCeremony/HandwrittenContractSignature) were WRONGLY folded into GV; they are a contract DOMAIN concern and are now body-owned by the Contract PROFILE (mirrors the §10 compliance fix). GV keeps only shared types (A2Envelope, BlockSignature, SignatureBundle, HashChain, SigningCeremony, HandwrittenSignature, OperationLog, ConsentReceipt, ComplianceFrameworkEnum, the §3 AI-audit AIAction/Instruction/AuditSession, …). Composed (this GV + Contract profile) reproduces the full v0.0.12 def set (lossless). v0.0.12 carried A2Envelope.$signatures[] multi-party + per-signer `signer`; v0.0.11 added OperationLog (§3). All other schemas $ref defs here.",
    "license": "Apache-2.0",
    "x-a2-role": "ssot",
    "x-a2-deprecation-policy": "Defs marked x-a2-deprecated remain available for 2 minor versions before removal.",
    "$defs": nd,
}
if "x-a2-input" in gv: gv8["x-a2-input"] = gv["x-a2-input"]

# ---- 4. validation --------------------------------------------------------------
def all_local_ref_names(doc): return set(re.findall(r'#/\$defs/([A-Za-z0-9_]+)', json.dumps(doc)))
missing = sorted(r for r in all_local_ref_names(gv8) if r not in nd)
# GV must be self-contained: it may reference ONLY itself, via LOCAL #/$defs refs.
# Any absolute a2-schema URL ref inside GV is a bug (e.g. stale vault/v0.0.6 refs
# carried in from the contract module). Flag them so they can never ship silently.
abs_self_refs = sorted(set(re.findall(r'"\$ref":\s*"(https://a2-schema\.org/[^"]+)"', json.dumps(gv8))))
print(f"GV v0.1.0 defs: {len(nd)}  (v0.0.14: {len(_V14)}, +{len(IDENTITY_DEFS)} identity evidence; changed: {_CHANGED_FROM_V14})  | contract closure → Contract profile (NOT GV): {len(closure)}")
print(f"dangling #/$defs refs in GV: {missing or 'NONE ✓'}")
print(f"absolute a2-schema refs inside GV (must be 0): {abs_self_refs or 'NONE ✓'}")
assert not abs_self_refs, f"GV contains absolute self-refs (should be local): {abs_self_refs}"
try:
    from jsonschema import Draft202012Validator
    Draft202012Validator.check_schema(gv8)
    print("draft 2020-12 metaschema: VALID ✓")
except Exception as e:
    print("metaschema ERROR:", str(e)[:200])

GV_HASH = "sha256:" + hashlib.sha256(json.dumps(gv8, sort_keys=True, ensure_ascii=False).encode()).hexdigest()

# ---- 5. profiles ----------------------------------------------------------------
sig_profile = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "$id": SIG_ID,
    "title": "Signature Profile v0.0.3", "version": "0.0.3",
    "description": "Profile selecting signature-related defs from Grand Vault v0.0.10. NO own def bodies — pure $ref aggregator.",
    "license": "Apache-2.0", "x-a2-role": "profile", "x-a2-base-schema": GV_REF_ID,
    "$defs": {"SignatureNode": {"oneOf": [
        {"$ref": GVREF + "BlockSignature"}, {"$ref": GVREF + "HandwrittenSignature"},
        {"$ref": GVREF + "BiometricCapture"}, {"$ref": GVREF + "SignatureBundle"}]}},
    "x-a2-included-defs": ["MLDSAAlgorithmEnum", "SignatureAlgorithmType", "LegacySignatureAlgEnum",
        "JAdESProfileEnum", "JAdESEtsiUEntry", "JAdESSigTst", "JAdESTstVD", "JAdESRVals", "JAdESXVals",
        "JCSCanonicalizationEnum", "JWSProtectedHeaderDecoded", "BlockSignature", "SignatureBundle",
        "HandwrittenSignature", "BiometricCapture", "BiometricTypeEnum"],
}
# Signature profile v0.0.4 = v0.0.3 + the §4b JWE encryption defs. Pinned to GV v0.0.14 as a whole
# (the JWE defs do not exist in v0.0.10; the v0.0.3 shared defs are byte-identical in v0.0.14).
_JWE_NAMES = [k for k in JWE_DEFS if not k.startswith("_____")]
sig4_profile = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "$id": SIG4_ID,
    "title": "Signature Profile v0.0.4", "version": "0.0.4",
    "description": "Profile selecting signature-related defs (JWS/JAdES, handwritten, biometric) and the JWE encryption defs (RFC 7516) from Grand Vault v0.0.14. NO own def bodies — pure $ref aggregator. v0.0.4 = v0.0.3 + JWEFlattenedJSON / JWEProtectedHeaderDecoded / JWEKeyManagementAlgEnum / JWEContentEncryptionAlgEnum.",
    "license": "Apache-2.0", "x-a2-role": "profile", "x-a2-base-schema": GV_ID,
    "$defs": {
        "SignatureNode": {"oneOf": [
            {"$ref": GV14REF + "BlockSignature"}, {"$ref": GV14REF + "HandwrittenSignature"},
            {"$ref": GV14REF + "BiometricCapture"}, {"$ref": GV14REF + "SignatureBundle"}]},
        "JWEFlattenedJSON": {"$ref": GV14REF + "JWEFlattenedJSON"}},
    "x-a2-included-defs": sig_profile["x-a2-included-defs"] + _JWE_NAMES,
}
# Signature profile v0.1.0 = v0.0.4 + the §5b identity-evidence defs. Pinned to GV v0.1.0 as a whole.
_ID_NAMES = [k for k in IDENTITY_DEFS if not k.startswith("_____")]
sig5_profile = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "$id": SIG5_ID,
    "title": "Signature Profile v0.1.0", "version": "0.1.0",
    "description": "Profile selecting signature-related defs (JWS/JAdES, handwritten, biometric), the JWE encryption defs (RFC 7516) and the §5b identity-evidence defs (ID-document photos + face check) from Grand Vault v0.1.0. NO own def bodies — pure $ref aggregator. v0.1.0 = v0.0.4 + IdentityEvidencePhoto / FaceCheck / FaceCheckPart.",
    "license": "Apache-2.0", "x-a2-role": "profile", "x-a2-base-schema": GV_ID,
    "$defs": {
        "SignatureNode": {"oneOf": [
            {"$ref": GV15REF + "BlockSignature"}, {"$ref": GV15REF + "HandwrittenSignature"},
            {"$ref": GV15REF + "BiometricCapture"}, {"$ref": GV15REF + "SignatureBundle"}]},
        "JWEFlattenedJSON": {"$ref": GV15REF + "JWEFlattenedJSON"},
        "IdentityEvidencePhoto": {"$ref": GV15REF + "IdentityEvidencePhoto"}},
    "x-a2-included-defs": sig4_profile["x-a2-included-defs"] + _ID_NAMES,
}
# Contract profile body-owning (GV-lean FIX): place the §8 contract defs in the PROFILE.
# Contract defs reference EACH OTHER, so rewrite selectively: a #/$defs/X ref to another
# contract-owned def stays LOCAL; a ref to a GV-resident SHARED type (X not contract-owned)
# becomes an absolute GV ref. (Compliance could blanket-rewrite because its defs don't ref
# each other; contract cannot.)
_CT_OWNED = set(_CT_OWNED_RAW)
def _ct_place(body):
    def repl(m):
        x = m.group(1)
        return '"$ref": "#/$defs/%s"' % x if x in _CT_OWNED else '"$ref": "%s%s"' % (GVREF, x)
    return json.loads(re.sub(r'"\$ref":\s*"#/\$defs/([A-Za-z0-9_]+)"', repl, json.dumps(body)))
# FULL contract module → profile (v0.1.11): restore ALL of a2_contract_module_v_00_01_06
# (85 defs, incl. the 49 substantive defs Opus dropped + the §-sections), so the contract
# vocabulary is complete. Rewrite refs: RENAME (Party→ContractParty …), stale absolute
# vault/v0.0.6 refs → the current GV pin, contract-internal refs → local.
#   - The 22 defs that ALSO exist in GV0.0.12 are taken from v0.0.12 (byte-identical) so the
#     lossless gate stays green; the other 63 come from the module (rewritten) as ADDITIONS.
def _ct_module_rewrite(body):
    s = json.dumps(body, ensure_ascii=False)
    s = re.sub(r'https://a2-schema\.org/vault/v[0-9.]+/schema\.json#/\$defs/', GVREF, s)  # GV refs → current pin
    def loc(m):
        x = m.group(1); nx = RENAME.get(x, x)
        return '"$ref": "#/$defs/%s"' % nx if x in cd else '"$ref": "%s%s"' % (GVREF, nx)
    return json.loads(re.sub(r'"\$ref":\s*"#/\$defs/([A-Za-z0-9_]+)"', loc, s))
_ct_owned = {}
for _name, _body in cd.items():
    _nm = RENAME.get(_name, _name)
    _ct_owned[_nm] = _ct_place(_V12[_nm]) if _nm in _V12 else _ct_module_rewrite(_body)
# Ensure EVERY GV0.0.12 contract def is in the profile (lossless) — incl. build-synthetic
# defs not in the module (ContractSigningCeremony / HandwrittenContractSignature).
for _n in _CT_OWNED_RAW:
    if _n not in _ct_owned and _n in _V12:
        _ct_owned[_n] = _ct_place(_V12[_n])
if _S8_MARKER in _V12:                       # GV0.0.12's §8 marker — keep for lossless reproduction
    _ct_owned[_S8_MARKER] = _V12[_S8_MARKER]
_ct_defs = {
    **_ct_owned,
    "ContractRoot": {"type": "object", "properties": {
        "$tag": {"const": "Contract"}, "id": {"$ref": GVREF + "NodeIdType"},
        "parties": {"type": "array", "items": {"$ref": "#/$defs/ContractParty"}},
        "clauses": {"type": "array", "items": {"$ref": "#/$defs/ContractClause"}},
        "signingCeremony": {"$ref": "#/$defs/ContractSigningCeremony"},
        "$signature": {"$ref": SIG_ID + "#/$defs/SignatureNode"},
        "$hashChain": {"$ref": GVREF + "HashChain"}}},
    "ContractConsentReceipt": {
        "$comment": "Contract-specific ConsentReceipt (ESIGN disclosure). Composes GV ConsentReceipt.",
        "allOf": [{"$ref": GVREF + "ConsentReceipt"}],
        "properties": {
            "contractId": {"type": "string"},
            "esIgnDisclosure": {"$ref": "#/$defs/ConsentToESign"}}},
}
# GV SHARED types this profile references (for x-a2-included-defs + validation).
_ct_gv_refs = sorted(set(re.findall(re.escape(GVREF) + r'([A-Za-z0-9_]+)', json.dumps(_ct_defs))))
ct_profile = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "$id": CT_ID,
    "title": "Contract Profile v0.1.11", "version": "0.1.11",
    "description": "Body-owning Contract DOMAIN profile (GV-lean). v0.1.11 RESTORES the FULL contract module a2_contract_module_v_00_01_06 (85 $defs across §1–§14: enums, parties, clauses/provisions, key terms, obligations, lifecycle, signatures, relationships, risk/compliance, JP-specific 電子署名法/印紙税法/下請法, US-specific HIPAA/state, financial, operational, and the ContractDocument root) — the 49 substantive defs that an earlier build had DROPPED are back. Refs: RENAME (Party→ContractParty …), shared types $ref Grand Vault v0.0.10, SignatureNode via the Signature profile. The 22 defs that also exist in GV0.0.12 are byte-identical to v0.0.12, so Composed (GV v0.0.13 + this profile) still reproduces the old GV v0.0.12 def set (lossless gate: tools/composed_lossless_test.py); the other 63 are additions.",
    "license": "Apache-2.0", "x-a2-role": "profile", "x-a2-base-schema": GV_REF_ID,
    "x-a2-depends-on": ["signature-profile-v0.0.3"],
    "$defs": _ct_defs,
    "x-a2-included-defs": _ct_gv_refs,
}
# body-owning compliance domain profile (GV-lean): owns the §10 entity defs; their local #/$defs
# refs are rewritten to absolute GV refs (all referenced types — NodeIdType/SignatureBundle/HashChain/
# ConfidenceType/IAL·AAL/ComplianceFrameworkEnum — are GV-resident shared types; none ref each other).
_comp_owned = json.loads(json.dumps(COMPLIANCE_PROFILE_DEFS).replace('"#/$defs/', '"' + GVREF))
comp_profile = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "$id": COMP_ID,
    "title": "Compliance Profile v0.0.2 — body-owning (GV-lean)", "version": "0.0.2",
    "description": "Body-owning compliance DOMAIN profile (GV-lean): owns the §10 compliance entity defs (ComplianceLog, AccessControlEvent, DataSubjectRequest, IncidentReport, PIIDetection, GovernanceAttestation, DataLineage) and $refs Grand Vault v0.0.10 for shared types (NodeIdType/SignatureBundle/HashChain/ConfidenceType/IAL·AAL/ComplianceFrameworkEnum) + ConsentReceipt/AIAction. These domain defs are NOT in GV.",
    "license": "Apache-2.0", "x-a2-role": "profile", "x-a2-base-schema": GV_REF_ID,
    "$defs": {**_comp_owned, "ComplianceEvent": {"oneOf": [
        {"$ref": "#/$defs/ComplianceLog"}, {"$ref": "#/$defs/AccessControlEvent"},
        {"$ref": GVREF + "ConsentReceipt"}, {"$ref": "#/$defs/DataSubjectRequest"},
        {"$ref": "#/$defs/IncidentReport"}, {"$ref": "#/$defs/PIIDetection"},
        {"$ref": "#/$defs/GovernanceAttestation"}, {"$ref": GVREF + "AIAction"}]}},
    "x-a2-included-defs": ["ConsentReceipt", "ComplianceFrameworkEnum", "AIAction", "Instruction", "AuditSession"],
}

# profile $ref + included-defs must resolve to GV defs
def check_profile(p):
    bad = [r for r in re.findall(re.escape(GVREF) + r'([A-Za-z0-9_]+)', json.dumps(p)) if r not in nd]
    bad += [d for d in p.get("x-a2-included-defs", []) if d not in nd]
    # LOCAL #/$defs refs must resolve within the profile's OWN $defs (body-owning profiles).
    own = set(p.get("$defs", {}))
    bad += ["#/$defs/" + r for r in re.findall(r'"#/\$defs/([A-Za-z0-9_]+)"', json.dumps(p.get("$defs", {}))) if r not in own]
    return sorted(set(bad))
print("signature-profile unresolved:", check_profile(sig_profile) or "NONE ✓")
def check_profile_gv14(p):
    bad = [r for r in re.findall(re.escape(GV14REF) + r'([A-Za-z0-9_]+)', json.dumps(p)) if r not in nd]
    bad += [d for d in p.get("x-a2-included-defs", []) if d not in nd]
    return sorted(set(bad))
print("signature-profile v0.0.4 unresolved:", check_profile_gv14(sig4_profile) or "NONE ✓")
assert not check_profile_gv14(sig4_profile)
def check_profile_gv15(p):
    bad = [r for r in re.findall(re.escape(GV15REF) + r'([A-Za-z0-9_]+)', json.dumps(p)) if r not in nd]
    bad += [d for d in p.get("x-a2-included-defs", []) if d not in nd]
    return sorted(set(bad))
print("signature-profile v0.1.0 unresolved:", check_profile_gv15(sig5_profile) or "NONE ✓")
assert not check_profile_gv15(sig5_profile)
print("contract-profile  unresolved:", check_profile(ct_profile) or "NONE ✓")
print("compliance-profile unresolved:", check_profile(comp_profile) or "NONE ✓")
# law profile is HAND-WRITTEN (like delegation) — build.py never writes it, but it
# gets the same resolution check (read from disk; skip silently if absent).
_law_path = os.path.join(OUT, "profiles/law/latest/schema.json")
if os.path.exists(_law_path):
    law_profile = json.load(open(_law_path, encoding="utf-8"))
    print("law-profile       unresolved:", check_profile(law_profile) or "NONE ✓")
    try:
        from jsonschema import Draft202012Validator as _V
        _V.check_schema(law_profile)
        print("law-profile metaschema: VALID ✓")
    except ImportError:
        pass

# ---- 6. tiers / tier-config meta: NOT published (decision 2026-06-17) -----------
# Tier configs are INTERNAL build manifests: they select GV defs per app/doctype AND
# carry app-specific UI/look metadata (x-a2-ui, per-property meta, the seed for
# $formDesign). They are NOT part of the public schema vocabulary, so this publisher
# does NOT generate or emit any tier config or tier-config meta-schema.
# Public surface = Grand Vault + profiles ONLY. Tier sources live in dx-platform
# (xml/ichiriXML/tier_configs/). See docs/schema-architecture.md §8.

# ---- 7. write (path-aligned: file path == $id URL path; site root = repo root) ---
def id_to_path(schema_id):
    assert schema_id.startswith(DOMAIN), schema_id
    return os.path.join(OUT, schema_id[len(DOMAIN):])   # strip domain -> repo-root-relative
def latest_path(rel_or_id_path):
    parts = rel_or_id_path.split(os.sep); parts[-2] = "latest"; return os.sep.join(parts)
def w(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    print("wrote", os.path.relpath(path, OUT), f"({os.path.getsize(path)} bytes)")

# canonical, immutable, version-pinned artifacts at their $id paths + a `latest` alias.
# Public surface = Grand Vault + profiles ONLY (no tiers — see §6 above).
# The `latest` copy is byte-identical (its internal $id still names the real version —
# `latest` is a convenience mirror, never a distinct identity).
# Signature profile v0.0.3 and v0.0.4 are FROZEN (published) — not rewritten; v0.1.0 is the new `latest`.
# GV v0.0.14 is FROZEN — not rewritten; v0.1.0 is the new `latest`.
for obj in (gv8, sig5_profile, ct_profile, comp_profile):
    p = id_to_path(obj["$id"])
    w(p, obj)
    w(latest_path(p), obj)

# ---- 8. migrate frozen legacy versions into the path-aligned layout --------------
# Older published files were flat (schemas/<name>-vNN.json). Relocate each to its $id
# path so its URL resolves; tiers also get $id + a resolvable $schema. Content of
# schema bodies is preserved byte-for-byte (frozen versions stay immutable).
LEGACY = os.path.join(OUT, "schemas")
def migrate_legacy():
    if not os.path.isdir(LEGACY): return
    for root, _, files in os.walk(LEGACY):
        for fn in files:
            if not fn.endswith(".json"): continue
            src = os.path.join(root, fn)
            doc = json.load(open(src, encoding="utf-8"))
            if doc.get("kind") == "tier-config":          # legacy tier → new layout + fixes
                t, v = doc.get("tier"), doc.get("version")
                doc["$schema"] = TIER_META_ID
                doc["$id"] = f"{DOMAIN}tier-configs/{t}/v{v}/config.json"
                dst = id_to_path(doc["$id"])
            elif isinstance(doc.get("$id"), str) and doc["$id"].startswith(DOMAIN):
                dst = id_to_path(doc["$id"])
            else:
                print("  ⚠ legacy file has no a2-schema $id, leaving in place:", fn); continue
            if os.path.abspath(dst) == os.path.abspath(src): continue
            if os.path.exists(dst):    # build already wrote this version — its output wins
                continue
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "w", encoding="utf-8") as f:
                json.dump(doc, f, ensure_ascii=False, indent=2)
            print("migrated legacy", fn, "->", os.path.relpath(dst, OUT))
migrate_legacy()

# ---- 9. normalize: a vault file must reference ONLY itself, via LOCAL refs --------
# Fixes the stale absolute vault/v0.0.6 refs that the contract module carried into
# every GV build (incl. the frozen v0.0.8). Idempotent: rewrites absolute a2-schema
# vault refs -> #/$defs/ in any vault/**/schema.json, then asserts none remain.
def normalize_vault_self_refs():
    for f in glob.glob(os.path.join(OUT, "vault", "**", "schema.json"), recursive=True):
        txt = open(f, encoding="utf-8").read()
        fixed = re.sub(r'https://a2-schema\.org/vault/v[0-9.]+/schema\.json#/\$defs/',
                       '#/$defs/', txt)
        if fixed != txt:
            open(f, "w", encoding="utf-8").write(fixed)
            print("normalized self-refs in", os.path.relpath(f, OUT))
        leftover = re.findall(r'"\$ref":\s*"(https://a2-schema\.org/vault/[^"]+)"', fixed)
        assert not leftover, f"{f} still has absolute vault refs: {leftover[:2]}"
normalize_vault_self_refs()

print("\nGV_HASH =", GV_HASH)
print("NOTE: after a clean run, delete the now-empty legacy schemas/ dir (one-time).")
