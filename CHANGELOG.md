# Changelog

All notable changes to this project are recorded in this file. semantic-release writes each entry from the Conventional Commits merged since the release before it, and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.8.11](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.10...v2.8.11) (2027-01-02)

### Bug Fixes

* **sysmon:** log programs and libraries put in System32 ([5e82292](https://github.com/hyperi-io/edge-integration-windows/commit/5e822923b2256eb466495eefc4ff254d46314509))

## [2.8.10](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.9...v2.8.10) (2027-01-02)

### Bug Fixes

* **wef:** audit file changes and warn on silent Defender ([e95c412](https://github.com/hyperi-io/edge-integration-windows/commit/e95c41225c7f7bc2dfe17d7eb8891dec4d49a62c))

## [2.8.9](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.8...v2.8.9) (2027-01-02)

### Bug Fixes

* **sysmon:** write rules the way Sysmon names things ([53942e6](https://github.com/hyperi-io/edge-integration-windows/commit/53942e69c8593e9a98b41f1cfe3d8c37f110d7a8))

## [2.8.8](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.7...v2.8.8) (2027-01-02)

### Bug Fixes

* log reads of login files on developers' machines ([c1eaadd](https://github.com/hyperi-io/edge-integration-windows/commit/c1eaaddef8eb22445278fa8c8984fcf1cb606f17))

## [2.8.7](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.6...v2.8.7) (2027-01-01)

### Bug Fixes

* endpoint alignment and Ansible roles ([f600360](https://github.com/hyperi-io/edge-integration-windows/commit/f60036000d11e67989c290d6cf4a397a59843947))

## [2.8.6](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.5...v2.8.6) (2026-12-31)

### Bug Fixes

* **sysmon:** name an event after a rule that fully matched ([db9556f](https://github.com/hyperi-io/edge-integration-windows/commit/db9556fabb1930101d217d72e1bfc118e71f2819))

## [2.8.5](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.4...v2.8.5) (2026-12-28)

### Bug Fixes

* **wef:** support a Linux collector that takes events over HTTPS ([9f4ff74](https://github.com/hyperi-io/edge-integration-windows/commit/9f4ff746a6ac7cd140766eeb33c7e45366ee9565))

## [2.8.4](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.3...v2.8.4) (2026-12-28)

### Bug Fixes

* **wef:** leave out firewall blocks Windows adds for its own apps ([bf71ba6](https://github.com/hyperi-io/edge-integration-windows/commit/bf71ba6ba9cb13502aa6c92a2d30b9404bd17c8b))

## [2.8.3](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.2...v2.8.3) (2026-12-28)

### Bug Fixes

* **rules:** build event forwarding from hyperi-agent's shared rules ([9b57653](https://github.com/hyperi-io/edge-integration-windows/commit/9b576536d316c519f4beb5b9787a246a8392ab82))

## [2.8.2](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.1...v2.8.2) (2026-12-27)

### Bug Fixes

* **wef:** forward the attack events low and medium missed ([0706efe](https://github.com/hyperi-io/edge-integration-windows/commit/0706efe5bd4d1c858bcf48dec0d77ddb99eed1c3))

## [2.8.1](https://github.com/hyperi-io/edge-integration-windows/compare/v2.8.0...v2.8.1) (2026-12-27)

### Bug Fixes

* **sysmon:** name the rule behind an event and its technique ([bab4cc0](https://github.com/hyperi-io/edge-integration-windows/commit/bab4cc09437b9b2a329bc1f9ba431f3af43fbdf4))

## [2.8.0](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.35...v2.8.0) (2026-12-27)

### Features

* **tls:** report each host's TLS settings against a profile ([42d03ec](https://github.com/hyperi-io/edge-integration-windows/commit/42d03ec1cf226810255f6c9d63784088b0343acd))

## [2.7.35](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.34...v2.7.35) (2026-12-27)

### Bug Fixes

* **sysmon:** restore Sysmon after a failed install ([f6677d9](https://github.com/hyperi-io/edge-integration-windows/commit/f6677d9350a4fd1eea1ce16e6f84647b89366e77)), closes [#63](https://github.com/hyperi-io/edge-integration-windows/issues/63)

## [2.7.34](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.33...v2.7.34) (2026-12-26)

### Bug Fixes

* **sysmon:** log events an attacker could hide in exclusions ([d12cf68](https://github.com/hyperi-io/edge-integration-windows/commit/d12cf68f367040b51810831a4a99655eb7c81d89))

## [2.7.33](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.32...v2.7.33) (2026-12-26)

### Bug Fixes

* **sysmon:** match image loads by path ([6736248](https://github.com/hyperi-io/edge-integration-windows/commit/6736248f4e49770a4f01a9daa0e871bbf88318ed))

## [2.7.32](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.31...v2.7.32) (2026-12-10)

### Bug Fixes

* **ci:** select runners from the org map ([e0a74c2](https://github.com/hyperi-io/edge-integration-windows/commit/e0a74c2c457ba9fdb240d8cf0f93a514a80540cb))

## [2.7.31](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.30...v2.7.31) (2026-11-28)

### Bug Fixes

* release security and setup script bugs ([25bc54e](https://github.com/hyperi-io/edge-integration-windows/commit/25bc54ec924acadc9c7f2cc83e5a84ffa633f5ac))

## [2.7.30](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.29...v2.7.30) (2026-11-24)

### Bug Fixes

* **wef:** add webserver and sql event overlays ([dd78880](https://github.com/hyperi-io/edge-integration-windows/commit/dd78880877d233245776e1746b57345822f71bd5))

## [2.7.29](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.28...v2.7.29) (2026-11-24)

### Bug Fixes

* **wef:** stop duplicate AD CS events ([f7d455b](https://github.com/hyperi-io/edge-integration-windows/commit/f7d455bcfbc66a690a8c7b12445f7ab6f5e0e209))

## [2.7.29](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.28...v2.7.29) (2026-11-23)

### Bug Fixes

* **wef:** stop duplicate AD CS events ([f7d455b](https://github.com/hyperi-io/edge-integration-windows/commit/f7d455bcfbc66a690a8c7b12445f7ab6f5e0e209))

## [2.7.28](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.27...v2.7.28) (2026-11-23)

### Bug Fixes

* **wef:** skip subscriptions with no queries ([07455b0](https://github.com/hyperi-io/edge-integration-windows/commit/07455b0bb8e97a302a1499b98cb39cca056efda1))

## [2.7.27](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.26...v2.7.27) (2026-11-23)

### Bug Fixes

* **wef:** restart pilot WinRM in the flow test from an admin host ([795f185](https://github.com/hyperi-io/edge-integration-windows/commit/795f1856b43d6d47a867b4a07520d35a7b087006))

## [2.7.26](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.25...v2.7.26) (2026-11-23)

### Bug Fixes

* **wef:** forward AD CS and AD FS audit events ([5e8e9b7](https://github.com/hyperi-io/edge-integration-windows/commit/5e8e9b7fd69335bb37cbff6f1d7f029d924788c6)), closes [#19](https://github.com/hyperi-io/edge-integration-windows/issues/19)

## [2.7.25](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.24...v2.7.25) (2026-11-23)

### Bug Fixes

* **deps:** use Node v26 for releases ([0231246](https://github.com/hyperi-io/edge-integration-windows/commit/02312464791841fb6c05cde265a2f28f320f0afc))

## [2.7.24](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.23...v2.7.24) (2026-11-23)

### Bug Fixes

* **wef:** add manual screenshots and fix GPO file endings ([a9d020d](https://github.com/hyperi-io/edge-integration-windows/commit/a9d020dde0c36416181d2fe2c5972fc47c4118db))

## [2.7.23](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.22...v2.7.23) (2026-11-23)

### Bug Fixes

* **wef:** split the WEF selection into low, medium and high levels ([0bfe7f1](https://github.com/hyperi-io/edge-integration-windows/commit/0bfe7f1ee26496eedfeb7e40238a7fbfeeab2a57))

## [2.7.22](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.21...v2.7.22) (2026-11-22)

### Bug Fixes

* **wef:** add a setup app guide with cropped screenshots ([63d7fce](https://github.com/hyperi-io/edge-integration-windows/commit/63d7fce041141bdb6ffc7ff998e06ff783275984))

## [2.7.21](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.20...v2.7.21) (2026-11-22)

### Bug Fixes

* **wef:** audit direct DNS writes to AD ([bb175dd](https://github.com/hyperi-io/edge-integration-windows/commit/bb175ddf927125999d7ef0f95c5b6fb4ab95dccf))

## [2.7.20](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.19...v2.7.20) (2026-11-22)

### Bug Fixes

* **wef:** rename second collector option and align Collector label ([ef28b14](https://github.com/hyperi-io/edge-integration-windows/commit/ef28b1409f138d85ff6138ca3cab006b7816ef48))

## [2.7.19](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.18...v2.7.19) (2026-11-22)

### Bug Fixes

* **wef:** forward the DNS Server Audit log ([aa2eb7b](https://github.com/hyperi-io/edge-integration-windows/commit/aa2eb7b027700176f3e04bfe004fa81114bc0a04))

## [2.7.18](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.17...v2.7.18) (2026-11-22)

### Bug Fixes

* **wef:** audit directory changes and let WEF read SMBClient and CAPI2 ([4bd5076](https://github.com/hyperi-io/edge-integration-windows/commit/4bd5076dc8bcce1cccbf093c1b5155481064206e))

## [2.7.17](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.16...v2.7.17) (2026-11-21)

### Bug Fixes

* **sysmon:** use built-in Sysmon when the Windows feature is on ([77579ec](https://github.com/hyperi-io/edge-integration-windows/commit/77579ec759b9955d462fecdc8dd1506256ee8b49))

## [2.7.16](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.15...v2.7.16) (2026-11-21)

### Bug Fixes

* **wef:** allow DC forwarding and start WinRM at policy refresh ([a9d06d5](https://github.com/hyperi-io/edge-integration-windows/commit/a9d06d5f021828210ef7b60a076cf66a62096025))

## [2.7.15](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.14...v2.7.15) (2026-11-21)

### Bug Fixes

* **wef:** turn on 3 event logs for the subscription ([54656f5](https://github.com/hyperi-io/edge-integration-windows/commit/54656f52006e639bff4d2d3fa4c59add68d63a5a))

## [2.7.14](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.13...v2.7.14) (2026-11-21)

### Bug Fixes

* **wef:** offer the domain's issuing CAs for the HTTPS issuer ([7add031](https://github.com/hyperi-io/edge-integration-windows/commit/7add031a69901513097333455c540774e440301d))

## [2.7.13](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.12...v2.7.13) (2026-11-21)

### Bug Fixes

* **sysmon:** retry installs when event manifest registration fails ([517f2df](https://github.com/hyperi-io/edge-integration-windows/commit/517f2df39d8131be2e7f4eebd5755221b03d095a))

## [2.7.12](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.11...v2.7.12) (2026-11-21)

### Bug Fixes

* **wef:** pass +rndPass and +Answer directly to ktpass ([0c99dfd](https://github.com/hyperi-io/edge-integration-windows/commit/0c99dfde8ce1945f96d8608321be1d7e5b54b3e8))

## [2.7.11](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.10...v2.7.11) (2026-11-21)

### Bug Fixes

* **wef:** add NETWORK SERVICE to Event Log Readers by SID ([7f7ea07](https://github.com/hyperi-io/edge-integration-windows/commit/7f7ea07b33423b6325c5b8bd5a7ae8fdb1324a52))

## [2.7.10](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.9...v2.7.10) (2026-11-21)

### Bug Fixes

* **wef:** run the flow test on a stock pilot and match its marker ([f612ac6](https://github.com/hyperi-io/edge-integration-windows/commit/f612ac65ab037d0b52f6354e8aeebfa6df0070bb))

## [2.7.9](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.8...v2.7.9) (2026-11-21)

### Bug Fixes

* **wef:** fit setup tabs without scrolling and fix collector setup ([779c384](https://github.com/hyperi-io/edge-integration-windows/commit/779c384027fdb86f3668208189a429694842f558))

## [2.7.8](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.7...v2.7.8) (2026-11-21)

### Bug Fixes

* **wef:** split subscriptions and add a pilot test ([45128f3](https://github.com/hyperi-io/edge-integration-windows/commit/45128f3526162823ce0049a58e3534c9e8c0bc2d))

## [2.7.7](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.6...v2.7.7) (2026-11-21)

### Bug Fixes

* **wef:** set up Windows collectors remotely and show tabs by type ([21c9dfc](https://github.com/hyperi-io/edge-integration-windows/commit/21c9dfce7cfc3439c0f40b16e23cbec2d1e65094))

## [2.7.6](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.5...v2.7.6) (2026-11-21)

### Bug Fixes

* **wef:** register the hub's http/ SPN beside host/ ([b6a3922](https://github.com/hyperi-io/edge-integration-windows/commit/b6a3922261a375e8c90f26b99db34f18fb1df32c))

## [2.7.5](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.4...v2.7.5) (2026-11-20)

### Bug Fixes

* **wef:** keep Run-key permissions when auditing writes ([#13](https://github.com/hyperi-io/edge-integration-windows/issues/13)) ([11414d8](https://github.com/hyperi-io/edge-integration-windows/commit/11414d8c817e614fbeee604e0eddf10dc82eb742))

## [2.7.4](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.3...v2.7.4) (2026-11-20)

### Bug Fixes

* **sysmon:** wait on uninstall and add bench repeats ([#12](https://github.com/hyperi-io/edge-integration-windows/issues/12)) ([cf333ab](https://github.com/hyperi-io/edge-integration-windows/commit/cf333ab982f9593e2c7b7a935ab1766ab6800030))

## [2.7.3](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.2...v2.7.3) (2026-11-20)

### Bug Fixes

* **sysmon:** merged Sysmon configs, installer, overlays, deployment and WEF setup ([f227a33](https://github.com/hyperi-io/edge-integration-windows/commit/f227a33657809ae284b7c5bddb936234819b8888)), closes [#9](https://github.com/hyperi-io/edge-integration-windows/issues/9)
* **wef:** collect Kerberos, DCSync and directory changes from DCs ([#10](https://github.com/hyperi-io/edge-integration-windows/issues/10)) ([6664be2](https://github.com/hyperi-io/edge-integration-windows/commit/6664be269cc9e01ecdfbc80ea6795855cb97aa51))

## [2.7.2](https://github.com/hyperi-io/edge-integration-windows/compare/v2.7.1...v2.7.2) (2026-11-20)

### Bug Fixes

* **wef:** renumber the query Ids and drop the repeated 5632 select ([#7](https://github.com/hyperi-io/edge-integration-windows/issues/7)) ([4e0746c](https://github.com/hyperi-io/edge-integration-windows/commit/4e0746cc2e5ae2507389e8820f451716bd33ebf7))

## HyperCollector 2.x

This repo continues the Windows integration of HyperCollector 2.x, so its releases carry on from 2.7.1. The 2.x releases below are from the HyperCollector Integration Repository. [History](docs/history.md) says where each part went.

### 2.7.1 (2024-11-07)

- The hosted-service components merged in.
- Sysmon and its config updated for Sysmon 15.

### 1.9 (2023-11-27)

- Stand-alone Sysmon deployment split out of the NXLog deployment.

### 1.8 (2023-11-20)

- The Beats installer merged in.

### 1.7 (2023-11-08)

- The Linux endpoint, WEC deploy, Sysmon deploy and NXLog deploy repos merged into one.
