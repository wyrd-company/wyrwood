---
wyrwood: minor
wyrwood-docs: minor
---

`wyrwood bind --directory NAME` and `BindRequest.Directory` in the Go `operator` package give a consumer directory name to a dev container or Compose key, as **Bind by typed key** does in the web interface. The agent then prepares the directory and its sockets before the container exists, so the first start of a container that a script sets up finds working sockets. A binding returns its `directory`. A bind without a directory name works as before. A bind that names a directory the binding does not have fails with exit status 10. Upgrade the controller before you use the option: an earlier controller refuses it. An agent also reports a container again when a binding moves it to another directory, so **Container setup** names the new directory at once and not only after the next container event.
