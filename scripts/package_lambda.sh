#!/bin/sh
# Build the Lambda zip (arm64, Python 3.12): dependencies + the nightshift package + scenarios.
set -e
cd "$(dirname "$0")/.."
rm -rf build/lambda && mkdir -p build/lambda
uv pip install --quiet --target build/lambda --python-platform aarch64-manylinux2014 --python-version 3.12 --only-binary=:all: \
  "strands-agents==1.68.0" "boto3==1.44.13" pydantic
cp -r src/nightshift build/lambda/
cp -r scenarios build/lambda/
(cd build/lambda && zip -qr ../lambda.zip .)
ls -lh build/lambda.zip
