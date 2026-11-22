# Compliant DPDP Act §8(5) & §16 Terraform S3 Residency + Encryption Template
provider "aws" {
  region = "ap-south-1"
}

resource "aws_s3_bucket" "kyc_documents" {
  bucket = "kycpay-user-documents"
  acl    = "private"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "aws:kms"
      }
    }
  }
}
