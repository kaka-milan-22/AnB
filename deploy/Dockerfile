# Context contains only a static Linux Bob for the target architecture.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.source="https://github.com/kaka-milan-22/AnB"
COPY --chmod=0555 bob /bob
USER 65532:65532
ENTRYPOINT ["/bob"]
CMD ["serve", "--dir", "/state", "--addr", ":8443"]
