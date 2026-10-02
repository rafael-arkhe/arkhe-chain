import Lake
open Lake DSL

package «arkhe» {
}

@[default_target]
lean_lib «Arkhe» {
}

@[default_target]
lean_exe «arkhe» {
  root := `arkhe
}
