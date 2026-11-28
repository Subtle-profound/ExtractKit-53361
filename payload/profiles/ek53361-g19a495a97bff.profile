# 53361 per-kernel profile (g19a495a97bff) · KMI 6.1
# 9.503：worker_cfi_link 改成 kallsyms 里的函数入口（本机字节核过：入口处是 paciasp+stp 序言，
# 上游那套 +0x288 落在函数体中间；6.6/6.1/6.12 三颗镜像的 w 都是 0，alt 归零）。
# selinux/cred/skb/target 仍按公式（与上游 profile 逐字段一致）；结构偏移抄上游 6.1。
release=6.1.157-android14-11-g19a495a97bff
token=g19a495a97bff
worker_cfi_link=0xffffffc008e9d154
worker_cfi_link_alt=0x0
selinux_link=0xffffffc00a6fca40
cred_alloc_link=0xffffffc00810b7f8
cred_site_low21=0
skbdata_link=0xffffffc00812faa8
skbdata_site_low21=0x0
cred_req=176
cred_uid_off=0x24
cred_fsuid_off=0x2c
cred_caps_off=0x3c
target_link=0xffffffc00a4932a4
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xe0
skb_head_off=0xd8
skb_users_off=0xec
