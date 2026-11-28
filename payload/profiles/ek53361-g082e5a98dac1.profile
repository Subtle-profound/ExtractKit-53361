# 53361 per-kernel profile (g082e5a98dac1)
# 2026-11-28 由 boot 镜像的 kallsyms 按公式生成（worker=uhid_device_add_worker+w, w=0 同 6.6 兄弟;
# selinux=selinux_state; cred_alloc=prepare_creds+0x20; skbdata=sock_alloc_send_pskb+0x78;
# target=core_pattern+0xf4 —— 该四个偏移在 6.6.118-g5549 与 6.1.157 两颗上都实测一致）。
# 结构偏移按 6.6.118 家族继承（同 KMI），*_site_low21 沿用 wildcard=0。未真机验证。
release=6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k
token=g082e5a98dac1
worker_cfi_link=0xffffffc080e90c44
worker_cfi_link_alt=0x0
selinux_link=0xffffffc082396fd8
cred_alloc_link=0xffffffc080264f08
cred_site_low21=0
skbdata_link=0xffffffc08014fa1c
skbdata_site_low21=0x0
cred_req=184
cred_uid_off=0x28
cred_fsuid_off=0x34
cred_caps_off=0x44
target_link=0xffffffc082221fcc
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xd8
skb_head_off=0xd0
skb_users_off=0xe4
