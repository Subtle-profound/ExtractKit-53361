# 53361 per-kernel profile (ga812a1946391)
# 9.503：worker_cfi_link 改成 kallsyms 里的函数入口（本机字节核过：入口处是 paciasp+stp 序言，
# 上游那套 +0x288 落在函数体中间；6.6/6.1/6.12 三颗镜像的 w 都是 0，alt 归零）。
# cred/skb 站点由 wildcard 收敛成实测锚点（prepare_creds+0x20 / sock_alloc_send_pskb+0x78）。
release=6.6.118-android15-8-ga812a1946391-abogki576098434-4k
token=ga812a1946391
worker_cfi_link=0xffffffc080eb1b18
worker_cfi_link_alt=0x0
selinux_link=0xffffffc0823ca418
cred_alloc_link=0xffffffc08023870c
cred_site_low21=0
skbdata_link=0xffffffc080139128
skbdata_site_low21=0x0
cred_req=184
cred_uid_off=0x28
cred_fsuid_off=0x34
cred_caps_off=0x44
target_link=0xffffffc0822521c4
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xd8
skb_head_off=0xd0
skb_users_off=0xe4
