data "aws_security_group" "external" {
  name = "external"
}

module "literal_rule" {
  source = "./modules/rule_literal"
  sg_id  = "sg-12345678"
}

module "data_rule" {
  source = "./modules/rule_data"
  sg_id  = data.aws_security_group.external.id
}
