# demo bad terraform (public S3)
resource "aws_s3_bucket" "demo" {
  bucket = "my-public-bucket"
  acl    = "public-read"
}

resource "aws_security_group" "bad" {
  name = "open-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
