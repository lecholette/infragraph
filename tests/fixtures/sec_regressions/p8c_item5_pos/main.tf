resource "aws_s3_bucket" "lake" {
  bucket = "p8c-item5-pos"
}

module "a" {
  source = "./modules/a"
  bucket = aws_s3_bucket.lake.id
}
