-- leash builds only for Linux: every package has files under
-- "//go:build linux". Without this gopls on macOS checks each open file
-- alone and reports the functions of its neighbours as undefined.
return {
  {
    "neovim/nvim-lspconfig",
    opts = {
      servers = {
        gopls = {
          settings = {
            gopls = {
              env = { GOOS = "linux" },
            },
          },
        },
      },
    },
  },
}
