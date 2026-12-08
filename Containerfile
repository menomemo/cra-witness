FROM python:3.12-alpine
RUN apk add --no-cache binutils openssl clang lld
WORKDIR /opt/cra-witness
COPY pyproject.toml _build_backend.py LICENSE README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir --no-build-isolation --no-deps .
ENTRYPOINT ["cra-witness"]
