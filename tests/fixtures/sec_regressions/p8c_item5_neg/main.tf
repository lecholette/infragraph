resource "aws_s3_bucket" "lake" {
  bucket = "p8c-item5-lake"
}

resource "aws_s3_bucket" "other" {
  bucket = "p8c-item5-other"
}

module "a" {
  source = "./modules/a"
  bucket = aws_s3_bucket.other.id
}
