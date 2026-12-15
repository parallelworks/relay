FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:637006806544485983266d85ac381017d622521e489ec27acd81bb8a0574f99c
COPY . $SRC/relay
WORKDIR $SRC/relay
COPY .clusterfuzzlite/build.sh $SRC/
