# KycPay Infrastructure - Terraform Definition
# VIOLATION TP-003: AWS Region configured as us-east-1 (non-India data residency violation for personal data)
provider "aws" {
  region = "us-east-1"
}

# VIOLATION SEC-008: Sensitive KYC documents bucket configured with public-read ACL and no server-side encryption
resource "aws_s3_bucket" "kyc_documents" {
  bucket = "kycpay-user-documents-prod"
  acl    = "public-read"

  tags = {
    Environment = "production"
    Application = "KycPay"
    DataType    = "UserAadhaarAndPan"
  }
}

resource "aws_s3_bucket_public_access_block" "kyc_public_access" {
  bucket = aws_s3_bucket.kyc_documents.id

  # Public access explicitly permitted
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
