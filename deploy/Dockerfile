# Build from a directory containing only a static Linux Bob executable.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --chmod=0555 bob /bob
USER 65532:65532
ENTRYPOINT ["/bob"]
CMD ["serve", "--dir", "/state", "--addr", ":8443"]
