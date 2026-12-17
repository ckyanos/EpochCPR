return {
    mode = "epoch_cpr_plus",
    epoch_file = "/dev/shm/ptcpr_epochs.bin",
    slots = 64,
    max_members = 64,
    max_frame = 384,
    enable_l1_noise = true,
    enable_guard = true,
    protected_prefixes = { "/etc/", "/root/.ssh/", "/secrets/" },
    protected_suffixes = { ".env", "/id_rsa", "/credentials" },
}
