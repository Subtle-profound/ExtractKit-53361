# 53361 per-kernel profile (gdf8d34cadbf7) · KMI 6.12
# 9.503：worker_cfi_link 改成 kallsyms 里的函数入口（本机字节核过：入口处是 paciasp+stp 序言，
# 上游那套 +0x288 落在函数体中间；6.6/6.1/6.12 三颗镜像的 w 都是 0，alt 归零）。
# selinux/cred/skb/target 按公式；结构偏移取上游 6.12 默认 profile（cred 0xb8/0x28/0x34/0x44，skb 0xe0/0xd8/0xec）。
release=6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k
token=gdf8d34cadbf7
worker_cfi_link=0xffffffc080e997d0
worker_cfi_link_alt=0x0
selinux_link=0xffffffc0827d6520
cred_alloc_link=0xffffffc08019b1f0
cred_site_low21=0
skbdata_link=0xffffffc080141430
skbdata_site_low21=0x0
cred_req=184
cred_uid_off=0x28
cred_fsuid_off=0x34
cred_caps_off=0x44
target_link=0xffffffc08262416c
uhid_waitq_off=0x1178
uhid_input_data_off=0x56
uhid_read_base_off=0x58
uhid_worker_off=0x2400
skb_data_off=0xe0
skb_head_off=0xd8
skb_users_off=0xec
