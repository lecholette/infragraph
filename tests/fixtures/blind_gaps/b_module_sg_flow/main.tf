module "network" {
  source = "./modules/network"
}

module "alb" {
  source = "./modules/alb"
  sg_id  = module.network.sg_id
}
