"""AOF / ARTEX first-minutes containment. DRY_RUN=true only reports."""
import json, os, datetime
import boto3

DRY = os.environ.get("DRY_RUN", "true").lower() == "true"
TOPIC = os.environ.get("SNS_TOPIC_ARN")
PROTECTED = set(json.loads(os.environ.get("PROTECTED_PRINCIPALS", "[]")))
iam, ec2, sns = boto3.client("iam"), boto3.client("ec2"), boto3.client("sns")


def plan(event):
    d, acts = event.get("detail", {}), []
    if event.get("source") == "aws.guardduty":
        res = d.get("resource", {})
        ak = res.get("accessKeyDetails") or {}
        utype, user, key = ak.get("userType"), ak.get("userName"), ak.get("accessKeyId", "")
        if utype == "IAMUser" and user and key.startswith("AKIA"):
            acts.append(("deactivate_key", user, key))
        elif utype in ("AssumedRole", "Role") and user:
            acts.append(("revoke_role_sessions", user, None))
        inst = (res.get("instanceDetails") or {}).get("instanceId")
        if inst and res.get("resourceType") == "Instance":
            acts.append(("isolate_instance", inst, None))
    else:  # CloudTrail IoC match
        ui = d.get("userIdentity", {})
        if ui.get("type") == "IAMUser" and ui.get("accessKeyId", "").startswith("AKIA"):
            acts.append(("deactivate_key", ui.get("userName"), ui["accessKeyId"]))
        elif ui.get("type") == "AssumedRole":
            role = ui.get("sessionContext", {}).get("sessionIssuer", {}).get("userName")
            if role:
                acts.append(("revoke_role_sessions", role, None))
            arn = ui.get("arn", "")
            if "/i-" in arn:
                acts.append(("isolate_instance", arn.rsplit("/", 1)[-1], None))
    return [a for a in acts if a[1] not in PROTECTED]


def deactivate_key(user, key):
    iam.update_access_key(UserName=user, AccessKeyId=key, Status="Inactive")
    iam.tag_user(UserName=user, Tags=[{"Key": "aof-contained", "Value": now()}])


def revoke_role_sessions(role, _):
    # Same as console "Revoke active sessions": deny tokens issued before now
    iam.put_role_policy(RoleName=role, PolicyName="AWSRevokeOlderSessions", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*",
                       "Condition": {"DateLessThan": {"aws:TokenIssueTime": now()}}}]}))
    iam.tag_role(RoleName=role, Tags=[{"Key": "aof-contained", "Value": now()}])


def isolate_instance(instance_id, _):
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    sgs = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [inst["VpcId"]]},
                                              {"Name": "tag:aof-quarantine", "Values": ["true"]}])["SecurityGroups"]
    if not sgs:
        raise RuntimeError(f"No aof-quarantine SG in {inst['VpcId']}")
    ec2.create_snapshots(InstanceSpecification={"InstanceId": instance_id}, Description="aof-forensics",
                         CopyTagsFromSource="volume")
    ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[sgs[0]["GroupId"]])
    ec2.create_tags(Resources=[instance_id], Tags=[{"Key": "aof-contained", "Value": now()}])


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def handler(event, _ctx):
    actions, results = plan(event), []
    for name, a, b in actions:
        if DRY:
            results.append(f"DRY_RUN would {name} {a} {b or ''}")
            continue
        try:
            globals()[name](a, b)
            results.append(f"DONE {name} {a} {b or ''}")
        except Exception as e:  # keep going on partial failure
            results.append(f"FAILED {name} {a}: {e}")
    title = event.get("detail", {}).get("type") or event.get("detail", {}).get("eventName", "event")
    msg = {"trigger": title, "account": event.get("account"), "region": event.get("region"), "actions": results or ["no action (protected or not actionable)"]}
    if TOPIC:
        sns.publish(TopicArn=TOPIC, Subject=f"[AOF containment] {title}"[:100], Message=json.dumps(msg, indent=2))
    print(json.dumps(msg))
    return msg
