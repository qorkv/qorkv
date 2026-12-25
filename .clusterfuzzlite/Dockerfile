FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:7fdc970718a07947e79c44590bd26503ed46eb7c691fbef0214f7a9278c1d089
COPY . $SRC/qorkv
WORKDIR $SRC/qorkv
COPY .clusterfuzzlite/build.sh $SRC/
