FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETPLATFORM
COPY --chmod=0555 ${TARGETPLATFORM}/relay /relay
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/relay"]
CMD ["-config", "/etc/relay/config/config.json"]
