"""Reviewed Linux amd64 staging pins. See ops/services.md for the measurement scope."""

LOCKS = {
    'ops/services.lock.json': '072f94145ac1d8a176ac065605a1a8df7fac176c33bf3034b4243435b3fd8f6e',
    'ops/providers.lock.json': 'd8d660b7bc7bace13cf097bb54ba1a5eff40b2c630b81aa7a3411d8c02e081f4',
    'ops/misp-wheels.txt': '59090f59177c9927e2d9f346adaacc8d14d26d3e0a4ee92b9421d98058eda1ea',
    'ops/opencti-wheels.txt': '06da457be78e05425508f7f668cf4fe4e880e14eaa00fd1e9269bad6a11e5e92',
    'ops/falco.yaml': '6c7291e676db8008f58162f978f54fe69946f4d001954002fd22cc83dea5f6a4',
    'scripts/provider-loopback.cjs': 'a2ee64992ffb008d07546df0556af32355df04057ecd7e3a977804ddc4e6917c',
}

# Extracted byte length and SHA-256
FILES = {
    'etcd': (26079416, 'e3d7d2950b4efbebb7c585a5876c2dc7db4a0c4b8ed95939121be853e0c55a27'),
    'etcdctl': (17207480, 'a2ba61c41f98defc6cca6ecfdf17bf6595965e799b24be46250f344f40427ae9'),
    'etcdutl': (17248440, 'f60e5660a6d973c46a0aa21e7d505038961b12445c2018e98635d6f33c21dae3'),
    'kube-apiserver': (84046008, '3f676e71f2c933bc7cabb771f7c8d1c07803fcf1475affc9844587d780baee24'),
    'falco': (21681712, '702900ebeee85e03823f817af99a19fcc0389bfc8f9cacab251bcaac0981d02e'),
    'k8saudit': (10990488, '4c28b1bd3b12c5743d70d824055ed147cf3ab355c6d9b4b166959b3b28881acd'),
    'audit_rule': (266, '6c7291e676db8008f58162f978f54fe69946f4d001954002fd22cc83dea5f6a4'),
    'velero': (149083856, '6a80cc1bc64deb305b2dcecdc184808b704e42b9e454b529fb0a8cdcfb49bdcf'),
    'launcher': (3117, '026717222d675021a89685b5fb3cd31bb15734d955c67c546ee50b1e9a7ad8eb'),
    'engine': (16025296, '05d2c4500832dc69156ae86398c5755a36f34ae14bf3af3a9cd5665d2260d0df'),
    'security': (1623167, '9aabf8625cf6009f204156f0b8a9c99b6d120f2927e2f9740933a5401ca58bec'),
    'securityadmin': (1088, 'e9ea57d52b4efd85f0a5e40a9e2003b2a989e8b5f094641386d1cb501f940cdd'),
    'graphql': (43147285, '81649aace0105eb8b87f7b3bc802e658b0d286b368d95df4bd0dd2b5cea09725'),
    'loopback': (1019, 'a2ee64992ffb008d07546df0556af32355df04057ecd7e3a977804ddc4e6917c'),
    'database': (27150784, '23d1d333be984acd6991140c77dddb47b0cca4ab0bdc5f802612b992d15101b5'),
    'php': (6140384, 'c984d1f078b3b0c457520723e36ab0fdf34d53a587495784228e2e52e7e23e44'),
    'console': (2847, '91ec193eac4d44d1ac626b69b215b963db9fef2cfbe17f49fdb5991f53af3ecf'),
    'front': (4592, 'b2908887e2cdfa52a78729f0f4cb4bd50db2f6de68000b95c107020b2296f64c'),
    'attributes': (201696, '4670be4fb7faea733c0ca17bb4566e1bb3410797cb09206a488a8b12aaba265e'),
    'events': (450807, 'bcac44a056b195d43134787ec2e7439ae04c47f96cacd03a75bbcee3d69872f0'),
    'mispjson': (1877, 'd607c1f8924ee2b5af89dc1d4173a2bb6653b76c2b2943c090fda23d8f8f3f4c'),
}
