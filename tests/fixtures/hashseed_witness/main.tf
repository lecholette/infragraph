# One identity that may assume any role (NotAction iam:* on *) and two copies of a role whose unresolved policy may
# escalate. Both copies sit one hub hop from the identity, so the escalation witness is a tie the code must break the
# same way under every PYTHONHASHSEED.
module "notaction_admin_prod" { source = "./mods/notaction_admin" }
module "partial_resource_prod" { source = "./mods/partial_resource" }
module "partial_resource_staging" { source = "./mods/partial_resource" }
