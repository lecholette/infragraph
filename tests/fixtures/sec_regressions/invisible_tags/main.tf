resource "aws_s3_bucket" "b" {
  bucket = "invisible-tags"
  tags = {
    Name  = "a󠁁b"
    Owner = "c⁠d"
    Line  = "e f"
    Soft  = "g­h"
  }
}
