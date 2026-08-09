import re
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from typing import List, Dict, Optional

app = FastAPI()

class Action(BaseModel):
    owner: str
    name: str
    ref: str

class Workflow(BaseModel):
    trigger: str
    permissions: Dict[str, str]
    testsPassed: bool
    matrixComplete: bool
    failFast: bool
    actions: List[Action]
    environmentApproval: Optional[bool] = False

class Image(BaseModel):
    multiStage: bool
    runsAsRoot: bool
    secretMode: str
    criticalVulnerabilities: int
    digestPinned: bool

class ReleasePayload(BaseModel):
    target: str
    event: str
    ref: str
    workflow: Workflow
    image: Image

@app.post("/release-gate")
def evaluate_release_gate(payload: ReleasePayload):
    violations = []

    # 1. Permissions check (must be exact least privilege)
    required_perms = {"contents": "read", "packages": "write", "id-token": "none"}
    if payload.workflow.permissions != required_perms:
        violations.append("EXCESS_PERMISSION")

    # 2. PR Trigger check
    if payload.workflow.trigger == "pull_request_target" or (
        payload.event == "pull_request" and payload.workflow.trigger != "pull_request"
    ):
        violations.append("UNSAFE_PR_TRIGGER")

    # 3. Tests / Matrix / FailFast check
    if not payload.workflow.testsPassed or not payload.workflow.matrixComplete or payload.workflow.failFast:
        violations.append("TESTS_INCOMPLETE")

    # 4. Actions pinning check
    sha_regex = re.compile(r"^[0-9a-f]{40}$")
    for action in payload.workflow.actions:
        if action.owner.lower() != "actions":
            if not sha_regex.match(action.ref):
                if "MUTABLE_ACTION" not in violations:
                    violations.append("MUTABLE_ACTION")

    # 5. Image security & build checks
    if not payload.image.multiStage:
        violations.append("SINGLE_STAGE_IMAGE")

    if payload.image.runsAsRoot:
        violations.append("ROOT_RUNTIME")

    if payload.image.secretMode not in ["none", "buildkit"]:
        violations.append("SECRET_IN_LAYER")

    if payload.image.criticalVulnerabilities > 0:
        violations.append("CRITICAL_CVE")

    if not payload.image.digestPinned:
        violations.append("UNPINNED_IMAGE")

    # 6. Production-specific rules
    if payload.target == "production":
        if payload.event != "push" or payload.ref != "refs/heads/main":
            violations.append("INVALID_PRODUCTION_REF")
        if not payload.workflow.environmentApproval:
            violations.append("APPROVAL_REQUIRED")

    decision = "promote" if not violations else "block"
    return {"decision": decision, "violations": violations}
