import json, boto3
from moto import mock_aws
from cloudguard.checks import S3Public, SgOpenAdmin, IamWildcard, EbsUnencrypted, RdsPublic

@mock_aws
def test_s3_public_detected_and_clean():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="open-bucket")
    s3.put_bucket_policy(Bucket="open-bucket", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                       "Resource": "arn:aws:s3:::open-bucket/*"}]}))
    s3.create_bucket(Bucket="locked-bucket")
    s3.put_public_access_block(Bucket="locked-bucket", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    findings = S3Public().run(boto3.Session())
    ids = {f.resource for f in findings}
    assert "arn:aws:s3:::open-bucket" in ids
    assert "arn:aws:s3:::locked-bucket" not in ids
    assert findings[0].severity == "critical"

@mock_aws
def test_sg_open_admin():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="bad", Description="d", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    findings = SgOpenAdmin().run(boto3.Session())
    assert any(f.resource == sg and 22 in f.detail["open_ports"] for f in findings)

@mock_aws
def test_iam_wildcard():
    iam = boto3.client("iam", region_name="us-east-1")
    arn = iam.create_policy(PolicyName="godmode", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    }))["Policy"]["Arn"]
    findings = IamWildcard().run(boto3.Session())
    assert any(f.resource == arn for f in findings)

@mock_aws
def test_ebs_unencrypted():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    v = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)["VolumeId"]
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=True)
    findings = EbsUnencrypted().run(boto3.Session())
    res = {f.resource for f in findings}
    assert v in res

@mock_aws
def test_rds_public():
    rds = boto3.client("rds", region_name="us-east-1")
    rds.create_db_instance(DBInstanceIdentifier="pub", DBInstanceClass="db.t3.micro",
                           Engine="postgres", PubliclyAccessible=True,
                           MasterUsername="a", MasterUserPassword="password123", AllocatedStorage=20)
    findings = RdsPublic().run(boto3.Session())
    assert any("pub" in f.resource for f in findings)


class _FakeS3:
    """Stub S3 for the policy-status paths (no AWS, no moto)."""
    def __init__(self, policy, status):
        self.policy, self.status = policy, status
    def list_buckets(self): return {"Buckets": [{"Name": "cond-bucket"}]}
    def get_public_access_block(self, Bucket): raise Exception("NoSuchPublicAccessBlockConfiguration")
    def get_bucket_acl(self, Bucket): return {"Grants": []}
    def get_bucket_policy(self, Bucket): return {"Policy": json.dumps(self.policy)}
    def get_bucket_policy_status(self, Bucket):
        if self.status is None: raise Exception("AccessDenied")
        return {"PolicyStatus": {"IsPublic": self.status}}

class _FakeSession:
    def __init__(self, s3): self.s3 = s3
    def client(self, name, **kw):
        if name == "s3": return self.s3
        class _Sts:
            def get_caller_identity(self): return {"Account": "111122223333"}
        return _Sts()

_COND = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::cond-bucket/*", "Condition": {"StringEquals": {"aws:PrincipalAccount": "111122223333"}}}]}

def test_condition_restricted_policy_is_not_critical():
    # Real-AWS finding, 30 Nov 2026: S3 rated this policy not public (IsPublic False); it must not raise s3-public.
    from cloudguard.checks import S3WildcardPolicy
    sess = _FakeSession(_FakeS3(_COND, False))
    assert S3Public().run(sess) == []
    w = S3WildcardPolicy().run(sess)
    assert [f.resource for f in w] == ["arn:aws:s3:::cond-bucket"] and w[0].severity == "medium"

def test_s3_status_unavailable_falls_back_on_conditions():
    from cloudguard.checks import S3WildcardPolicy
    sess = _FakeSession(_FakeS3(_COND, None))
    assert S3Public().run(sess) == [] and len(S3WildcardPolicy().run(sess)) == 1
    unconditioned = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::cond-bucket/*"}]}
    sess2 = _FakeSession(_FakeS3(unconditioned, None))
    assert len(S3Public().run(sess2)) == 1 and S3WildcardPolicy().run(sess2) == []

def test_s3_says_public_is_critical_even_with_a_condition():
    from cloudguard.checks import S3WildcardPolicy
    sess = _FakeSession(_FakeS3(_COND, True))
    assert len(S3Public().run(sess)) == 1 and S3WildcardPolicy().run(sess) == []
