# APK signer fingerprint candidates — 2026-12-15

> **Status: research inventory only. No signer is trusted or enrolled by this report.**

## Scope and method

- Catalog inventory: 66 apps.
- Security-results snapshot: 2026-12-10T22:37:53+00:00 (scanner 2.6.3).
- APK assets with verified APK signatures in that snapshot: 260 (out of 337 APK assets).
- Unique app/signer pairs: 64; unique SHA-256 fingerprints: 63.
- Candidate shortlist: 11 app/signer pairs with source-verified package identity, unchanged signer history in the snapshot, and a matching latest GitHub release tag checked on 2026-12-15.

An APK signature being cryptographically valid proves integrity and signer identity for that APK; it does **not** independently prove that the signer is the legitimate publisher. Package identity marked `verified_source` is based on the scanner's source analysis. `history unchanged` means the scanner compared the current APK with the prior stable release for at least one asset and found the same signer. Neither condition alone is sufficient for automatic trust.

## Priority for manual publisher verification

| App | Repository | Package | Release checked | APK assets | SHA-256 certificate fingerprint |
|---|---|---|---|---:|---|
| arman-vpn-client | [armanlife/arman-vpn-client](https://github.com/armanlife/arman-vpn-client) | `com.arman.firefoxvpn` | v1.0.24 | 4 | `3fe60b0df1b9bccb9b1760628e4f60d8adc38324f61a7d01aa2430cbec717fac` |
| CCloud | [code3-dev/CCloud](https://github.com/code3-dev/CCloud) | `com.pira.ccloud` | v2.0.0 | 1 | `7fc59cf321c673ee7c12ff8dd2d5ee00534de6749e0e84e3a60e33483073f6af` |
| defyxVPN | [UnboundTechCo/defyxVPN](https://github.com/UnboundTechCo/defyxVPN) | `de.unboundtech.defyxvpn` | v5.17.4 | 4 | `e8ab7e027cddc89bbdabdd484d049ede181345bfa8de3623441b26f96468832e` |
| FG_MOBILE | [Freedom-Guard/FG_MOBILE](https://github.com/Freedom-Guard/FG_MOBILE) | `com.freedom.guard` | v12.0.3 | 4 | `70b353beabf3b8bef862eae60dfb3c33e55eb59bf6565055f213cd7de55a985b` |
| firefox-spider-vpn | [ppj30088-hash/firefox-spider-vpn](https://github.com/ppj30088-hash/firefox-spider-vpn) | `com.spider.firefoxvpn` | v1.2.0 | 8 | `5755ecc29d6d1e95d7f473c0ce78717835733987a9e6a2232444db15a12076be` |
| FoxyVPN | [Vauth/FoxyVPN](https://github.com/Vauth/FoxyVPN) | `com.vauth.foxyvpn` | v2.0.5 | 3 | `baca0aeff43d98243cbd1a744a5381b28725549ba53c9fdb7f5a95171946d9df` |
| hiddify-app | [hiddify/hiddify-app](https://github.com/hiddify/hiddify-app) | `app.hiddify.com` | v5.9.15 | 4 | `454bf1f622d0fd5ebf93d4ce51fe5d4a93083b710bf2a01480cd570254c73d92` |
| OmidVPN | [code3-dev/OmidVPN](https://github.com/code3-dev/OmidVPN) | `com.pira.omid` | v1.0.5 | 4 | `303b8e21b65d853672beb230eb1f623e1dd8d7ec646c1e722cdbfbd28a688d78` |
| ProxyCloud | [code3-dev/ProxyCloud](https://github.com/code3-dev/ProxyCloud) | `com.cloud.pira` | v3.9.0 | 4 | `fdd6ca961802ae42f48b36c1e372d0dc927f47f6357c39225dd1911cb3c24ea9` |
| purvpn | [davudsedft/purvpn](https://github.com/davudsedft/purvpn) | `com.dabut.purcow` | 17.0.5 | 3 | `eddcd5dff88cd893f08e65386f980467ba63b2423111cf3070769d090b4b164c` |
| sound_center | [Azare77/sound_center](https://github.com/Azare77/sound_center) | `app.soundcenter.player` | v1.3.0 | 3 | `3a0d3140017d3dac6134ca27446b06580430796a72420adb02a50ef77736a716` |

Latest release tags and APK asset counts were checked against the repositories' GitHub Releases API on 2026-12-15. These are **priority review candidates**, not approved trust entries.

## Complete candidate inventory

| App ID | App | Repository | Package | Package identity | Snapshot release | APK assets | Signer history | SHA-256 certificate fingerprint |
|---|---|---|---|---|---|---:|---|---|
| `aether` | Aether | [QW-AI-Code/Aether](https://github.com/QW-AI-Code/Aether) | `studio.cluvex.aether` | verified_source | v1.7.0-build.26 | 4 | not confirmed unchanged | `91b3019f60bff82594c342e5123c5cfaf8d14d9bdefb3be5cfd8187459cd7583` |
| `aetherst` | AetherST | [immaghzbad/AetherST](https://github.com/immaghzbad/AetherST) | `io.github.immaghzbad.aetherst` | verified_source | v1.7.1-android | 4 | not confirmed unchanged | `75fc1be41740822cfd2ee06d77d3a2dfbbe5cb835d4cec821c36f47a1ec94a00` |
| `alvand-player` | Alvand-Player | [Alvandcode/Alvand-Player](https://github.com/Alvandcode/Alvand-Player) | — | incomplete | v1.10.0 | 1 | not confirmed unchanged | `c6254783135a38255465a0cecec7216c0dc49f3c969b86c59b4456556ab725a7` |
| `amnezia-client` | amnezia-client | [amnezia-vpn/amnezia-client](https://github.com/amnezia-vpn/amnezia-client) | — | incomplete | 5.1.1.10 | 8 | not confirmed unchanged | `735ded9e687ab6b4ebc7b1f93b57f1f07310282167d160e684cfafaaff0d3e94` |
| `amneziawg-android` | amneziawg-android | [amnezia-vpn/amneziawg-android](https://github.com/amnezia-vpn/amneziawg-android) | — | incomplete | v3.1.20260814 | 1 | not confirmed unchanged | `76e3a7128368b69e24f752247cee4dbfe9bda4870d95e829cdb99548eb339f90` |
| `android` | android | [wgtunnel/android](https://github.com/wgtunnel/android) | — | incomplete | 5.12.0 | 6 | not confirmed unchanged | `5204d82e766e8aa14dcbb06dc70aebae2bdd812d4d6203cd521a8a685d7d3d80` |
| `androidsecurityscanner` | AndroidSecurityScanner | [Alvandcode/AndroidSecurityScanner](https://github.com/Alvandcode/AndroidSecurityScanner) | — | incomplete | v1.8.2 | 1 | not confirmed unchanged | `5653493dca50360d91219110423e9c20cd751b8b33574e7396f89d4c115314ce` |
| `anvex` | Anvex | [PishiKuchulu/Anvex](https://github.com/PishiKuchulu/Anvex) | — | incomplete | v4.15.10 | 4 | not confirmed unchanged | `43c337ec53d1ddb5cab7ba907ff59336ea39da9509173a08c6a53b8a0f1012ef` |
| `arcveepn` | ArcVeePN | [ProxyArc/ArcVeePN](https://github.com/ProxyArc/ArcVeePN) | — | incomplete | v3.1 | 2 | not confirmed unchanged | `92c722fa7f1b443ca0e07045bbd0ba1987efbfba91ea8a2f09196ab5389bd9a3` |
| `arman-vpn-client` | arman-vpn-client | [armanlife/arman-vpn-client](https://github.com/armanlife/arman-vpn-client) | `com.arman.firefoxvpn` | verified_source | v1.0.24 | 4 | unchanged (at least one APK) | `3fe60b0df1b9bccb9b1760628e4f60d8adc38324f61a7d01aa2430cbec717fac` |
| `baranvpn` | BaranVpn | [AppBaran/BaranVpn](https://github.com/AppBaran/BaranVpn) | `ir.baran.vpn` | verified_source | v.3.0.0 | 3 | not confirmed unchanged | `17982e7d91c43557305e8ff3e8bd50f2bfb8343d6e2f5e4dfa923643fe38a32e` |
| `begzarapp` | BegzarApp | [Begzar/BegzarApp](https://github.com/Begzar/BegzarApp) | — | incomplete | v8.0.0 | 4 | not confirmed unchanged | `c11b5d7bac4365a25ae1bc98ef8c0ba04e1e1b84fe84ef58ba305358a33cc34d` |
| `bpb-vpn` | BPB-VPN | [bia-pain-bache/BPB-VPN](https://github.com/bia-pain-bache/BPB-VPN) | — | incomplete | v1.3.2 | 4 | not confirmed unchanged | `f230a298eaffe742e285a656793498a6b4009dcb8fb5d01f405f76e244c9f8b5` |
| `bunkervpn` | BunkerVPN | [ANT1VEN0M/BunkerVPN](https://github.com/ANT1VEN0M/BunkerVPN) | — | incomplete | v1.4.10 | 2 | unchanged (at least one APK) | `2adc00c452e051f0033dd0bd22ed146adc1ac4f9c969eea6dda74e91c29c18f3` |
| `ccloud` | CCloud | [code3-dev/CCloud](https://github.com/code3-dev/CCloud) | `com.pira.ccloud` | verified_source | v2.0.0 | 1 | unchanged (at least one APK) | `7fc59cf321c673ee7c12ff8dd2d5ee00534de6749e0e84e3a60e33483073f6af` |
| `clashmetaforandroid` | ClashMetaForAndroid | [MetaCubeX/ClashMetaForAndroid](https://github.com/MetaCubeX/ClashMetaForAndroid) | — | incomplete | v2.11.37 | 5 | not confirmed unchanged | `5f5571af767fe0f611292aa088b445a05f725fb8262fb80a13b69e4d809ae1f1` |
| `clashmi` | clashmi | [KaringX/clashmi](https://github.com/KaringX/clashmi) | `com.nebula.clashmi` | verified_source | v1.0.34.2003 | 3 | not confirmed unchanged | `1c2f3e8b5c23cd875ebd93239a538493323a2602272f98dd87b9f972d89050af` |
| `concat` | Concat | [jub0t/Concat](https://github.com/jub0t/Concat) | `app.concat.editor` | verified_source | v0.2.14 | 1 | not confirmed unchanged | `923308579c0b6f4d6d9be39c504f5f05f248feeae41d5caece23f058a29d6e2e` |
| `defyxvpn` | defyxVPN | [UnboundTechCo/defyxVPN](https://github.com/UnboundTechCo/defyxVPN) | `de.unboundtech.defyxvpn` | verified_source | v5.17.4 | 4 | unchanged (at least one APK) | `e8ab7e027cddc89bbdabdd484d049ede181345bfa8de3623441b26f96468832e` |
| `dicodeping` | dicodePing | [mcodersir/dicodePing](https://github.com/mcodersir/dicodePing) | — | incomplete | v5.1.5 | 9 | not confirmed unchanged | `0a483317ee0bd0e2aea48d2be72c30f206d3cceb3f178ea18ca22a17d6cdfcc0` |
| `dioxamine` | Dioxamine | [rhythmcache/Dioxamine](https://github.com/rhythmcache/Dioxamine) | `io.github.rhythmcache.dioxamine` | verified_source | v0.0.6 | 1 | not confirmed unchanged | `7af9211687b386e689334e6b59d6ed878c832a47c442a199a1d59c7ff0c8dc1f` |
| `exclave` | Exclave | [dyhkwong/Exclave](https://github.com/dyhkwong/Exclave) | `io.nekohasekai.sagernet.plugin.naive` | verified_source | 0.17.81 | 8 | not confirmed unchanged | `e9fe39e1ce254c50c2f9470a757b378c0b7cc536119867f7691405b592e6994b` |
| `eye_guard` | eye_guard | [sajjadele/eye_guard](https://github.com/sajjadele/eye_guard) | `io.github.sajjadele.eyeguard` | verified_source | v1.4.1 | 1 | not confirmed unchanged | `92a9f289f8fa3bade66afc28e82057e1ca5c30e1c5f0c3a38528c64402aa797f` |
| `fg_mobile` | FG_MOBILE | [Freedom-Guard/FG_MOBILE](https://github.com/Freedom-Guard/FG_MOBILE) | `com.freedom.guard` | verified_source | v12.0.3 | 4 | unchanged (at least one APK) | `70b353beabf3b8bef862eae60dfb3c33e55eb59bf6565055f213cd7de55a985b` |
| `firefox-spider-vpn` | firefox-spider-vpn | [ppj30088-hash/firefox-spider-vpn](https://github.com/ppj30088-hash/firefox-spider-vpn) | `com.spider.firefoxvpn` | verified_source | v1.2.0 | 8 | unchanged (at least one APK) | `5755ecc29d6d1e95d7f473c0ce78717835733987a9e6a2232444db15a12076be` |
| `flclash` | FlClash | [chen08209/FlClash](https://github.com/chen08209/FlClash) | — | incomplete | v0.9.5 | 6 | not confirmed unchanged | `2859e236b6c1c6073773752678c52e8e902a9503ae9beed6729ca999c376841c` |
| `foxyvpn` | FoxyVPN | [Vauth/FoxyVPN](https://github.com/Vauth/FoxyVPN) | `com.vauth.foxyvpn` | verified_source | v2.0.5 | 3 | unchanged (at least one APK) | `baca0aeff43d98243cbd1a744a5381b28725549ba53c9fdb7f5a95171946d9df` |
| `freeport` | freeport | [mhammaddawudi/freeport](https://github.com/mhammaddawudi/freeport) | — | incomplete | v3.3.2 | 4 | not confirmed unchanged | `8cfa7974af3bfda7dc458a69b7915658fdedf8ede72276159b500630887294e5` |
| `happ-android` | happ-android | [Happ-proxy/happ-android](https://github.com/Happ-proxy/happ-android) | `Happ.Idolteam` | incomplete | 4.13.0 | 2 | unchanged (at least one APK) | `397e98abed03c5f263ffaf4e8a1043b2a59f538b99e75cf152fa05a7e8007d8d` |
| `hiddify-app` | hiddify-app | [hiddify/hiddify-app](https://github.com/hiddify/hiddify-app) | `app.hiddify.com` | verified_source | v5.9.15 | 4 | unchanged (at least one APK) | `454bf1f622d0fd5ebf93d4ce51fe5d4a93083b710bf2a01480cd570254c73d92` |
| `husi` | husi | [xchacha20-poly1305/husi](https://github.com/xchacha20-poly1305/husi) | — | conflict | v2.4.6 | 4 | not confirmed unchanged | `55d8507c1b28d64236004ebb5da704e37ace3f102e9f90c6e4ec4182cd390e9e` |
| `com.idol.store` | Idol Store | [Alvandcode/idol-store](https://github.com/Alvandcode/idol-store) | `com.idol.store` | verified_source | v1.0.28 | 1 | not confirmed unchanged | `cbdc28dde04da9d21d3d87194efa3de8b9c266b476ccf51fd8c0f69d8eab4a34` |
| `invizible` | InviZible | [Gedsh/InviZible](https://github.com/Gedsh/InviZible) | `pan.alexander.tordnscrypt.stable` | verified_source | v2.7.8-beta | 3 | not confirmed unchanged | `1ea09e9062285984ffe8965605edab8b01ed19dfa019c31484a3382accc19ace` |
| `karing` | karing | [KaringX/karing](https://github.com/KaringX/karing) | `com.nebula.karing` | verified_source | v1.2.26.2934 | 3 | not confirmed unchanged | `cec8ad03d42ffc2a49d25e8fe7f146bbe7efca4c09cee5f12eeda13e3eed9286` |
| `mahsang` | MahsaNG | [GFW-knocker/MahsaNG](https://github.com/GFW-knocker/MahsaNG) | `com.MahsaNG.EMS` | incomplete | v19-(1405-9-7) | 5 | not confirmed unchanged | `e2c23265d7b81c0a331b954902ff6a6c835bf1117ee61292c3b69f4a7c246b73` |
| `milinovpn` | Milinovpn | [miladjahani/Milinovpn](https://github.com/miladjahani/Milinovpn) | — | incomplete | v2.10.1 | 4 | not confirmed unchanged | `dd4907ecf104fc2e2e9d1c59beb437b3ce66eb15d396e54f1c3a0c2b46055cd7` |
| `msn-guard` | MSN-GUARD | [mbm110/MSN-GUARD](https://github.com/mbm110/MSN-GUARD) | — | incomplete | v3.5 | 4 | not confirmed unchanged | `52f82f0aa43de098fd57504069aaae8c6ae6ae638c9f87c8c133a200d9d9d550` |
| `neko-ray` | Neko-ray | [MRT-project/Neko-ray](https://github.com/MRT-project/Neko-ray) | — | incomplete | v1.10.19 | 5 | not confirmed unchanged | `b0901935d13f3971961d2c8db0ca1180b6b2b0354dbe0ddb2bc6c7c16a72679b` |
| `nekoboxforandroid` | NekoBoxForAndroid | [MatsuriDayo/NekoBoxForAndroid](https://github.com/MatsuriDayo/NekoBoxForAndroid) | — | incomplete | 1.4.2 | 4 | not confirmed unchanged | `35762758ce86a6ec297d9ccac689469bc43b9fed8ae1b27f100a86bbac00a055` |
| `nikang` | NikaNG | [mahsanet/NikaNG](https://github.com/mahsanet/NikaNG) | — | incomplete | v1.9.34 | 5 | not confirmed unchanged | `1bc26901d519d4700ddefb9da4e7d36dfffd6ac01d9a9e8991aaea2a74eb5b48` |
| `niloofar_vpn` | niloofar_vpn | [FossilizedProgrammer/niloofar_vpn](https://github.com/FossilizedProgrammer/niloofar_vpn) | `com.ffvpn.client` | verified_source | v1.8.0 | 3 | not confirmed unchanged | `da6b7103a6b363f8f81a484943bf8f23fe0bd46250f94d4eec28e8fddf4d271d` |
| `oblivion` | oblivion | [bepass-org/oblivion](https://github.com/bepass-org/oblivion) | `org.bepass.oblivion` | verified_source | v8 | 1 | not confirmed unchanged | `c58b45eaf71a4655f170173bd614e15249a9475de6f3969fbf0ea741ce2b03c5` |
| `omidvpn` | OmidVPN | [code3-dev/OmidVPN](https://github.com/code3-dev/OmidVPN) | `com.pira.omid` | verified_source | v1.0.5 | 4 | unchanged (at least one APK) | `303b8e21b65d853672beb230eb1f623e1dd8d7ec646c1e722cdbfbd28a688d78` |
| `openrung-mobile-app` | openrung-mobile-app | [openrung/openrung-mobile-app](https://github.com/openrung/openrung-mobile-app) | — | incomplete | v1.0.1 | 2 | unchanged (at least one APK) | `a1cf10a6748a60c1ca43c8e8a5e54f462023bdb5f650bbbf603b9ee56c9eb988` |
| `orbot-android` | orbot-android | [guardianproject/orbot-android](https://github.com/guardianproject/orbot-android) | — | incomplete | 17.9.9-RC-2-tor-0.4.9.18.1 | 2 | not confirmed unchanged | `a454b87a1847a89ed7f5e70fba6bba96f3ef29c26e0981204fe347bf231dfd5b` |
| `pattng` | PattNG | [patterniha/PattNG](https://github.com/patterniha/PattNG) | `Pattng.Idolteam` | incomplete | 2.4.5-P81 | 9 | not confirmed unchanged | `56be476c9af1699f503318d24e15d9d614dc02adc0ea07af1c237ec22b3dd13f` |
| `protasovvpn` | ProtasovVPN | [protasovvpn/ProtasovVPN](https://github.com/protasovvpn/ProtasovVPN) | — | incomplete | ProtasovVPN_0_6_9 | 1 | not confirmed unchanged | `efe372c5d9f2b626a41f8d5a43d5fe24d2decbfd6dd27cab4d13146265768afa` |
| `proxycloud` | ProxyCloud | [code3-dev/ProxyCloud](https://github.com/code3-dev/ProxyCloud) | `com.cloud.pira` | verified_source | v3.9.0 | 4 | unchanged (at least one APK) | `fdd6ca961802ae42f48b36c1e372d0dc927f47f6357c39225dd1911cb3c24ea9` |
| `purvpn` | purvpn | [davudsedft/purvpn](https://github.com/davudsedft/purvpn) | `com.dabut.purcow` | verified_source | 17.0.5 | 3 | unchanged (at least one APK) | `eddcd5dff88cd893f08e65386f980467ba63b2423111cf3070769d090b4b164c` |
| `rethink-app` | rethink-app | [celzero/rethink-app](https://github.com/celzero/rethink-app) | — | incomplete | v0.5.8 | 5 | not confirmed unchanged | `1f32d432e81a1dc5c00aafeb0c6636cd7819965d174420e59db9675dff7a88e9` |
| `rethink-app` | rethink-app | [celzero/rethink-app](https://github.com/celzero/rethink-app) | — | incomplete | v0.5.8 | 5 | not confirmed unchanged | `80e15f1ed5a1ec512c51e14aa29b18c7befe13c1acb6cfec4b87bd31d171fe7f` |
| `saman-aether` | saman-aether | [velnox4827/saman-aether](https://github.com/velnox4827/saman-aether) | — | incomplete | v2.1.0 | 3 | not confirmed unchanged | `03233edadf89ed27c7cf80452916a7bd25e8c74abe0f12d2eefcb8b290b48805` |
| `sing-box` | sing-box | [SagerNet/sing-box](https://github.com/SagerNet/sing-box) | — | incomplete | v1.14.8 | 10 | not confirmed unchanged | `32250a4b5f3a6733df57a3b9ec16c38d2c7fc5f2f693a9636f8f7b3be3549641` |
| `sing-box-plus` | sing-box-plus | [kyochikuto/sing-box-plus](https://github.com/kyochikuto/sing-box-plus) | — | incomplete | v1.14.4 | 10 | not confirmed unchanged | `cf84c6f80efc439287304460c2c6b20f11f2df91cd951539e87af8f7489d13f2` |
| `soldier-client` | Soldier-Client | [moorvye/Soldier-Client](https://github.com/moorvye/Soldier-Client) | — | incomplete | v2.4 | 5 | not confirmed unchanged | `5609340d0d14b4c0e9df029f97571d37df7e295b4b03b34e6c673ef12d725fa3` |
| `sound_center` | sound_center | [Azare77/sound_center](https://github.com/Azare77/sound_center) | `app.soundcenter.player` | verified_source | v1.3.0 | 3 | unchanged (at least one APK) | `3a0d3140017d3dac6134ca27446b06580430796a72420adb02a50ef77736a716` |
| `ultimatum` | Ultimatum | [gonzazoid/Ultimatum](https://github.com/gonzazoid/Ultimatum) | — | incomplete | 147.0.7727.93_android | 6 | not confirmed unchanged | `32a2fc74d731105859e5a85df16d95f102d85b22099b8064c5d8915c61dad1e0` |
| `unbar` | unbar | [viahamed/unbar](https://github.com/viahamed/unbar) | — | incomplete | v1.0.5 | 4 | not confirmed unchanged | `e5967d3b69c4ae6a918d667a99231b43493e624e92c712a0dccc8d40b1aa8ba1` |
| `usque-app` | usque-app | [GeorgeXie2333/usque-app](https://github.com/GeorgeXie2333/usque-app) | — | incomplete | v0.4.0 | 4 | not confirmed unchanged | `087cce9ace990b160204908a44c3e73808c5567685cf1b9cf0ae3ad033f9901a` |
| `V2rayng.Idolteam` | V2rayNG | [2dust/v2rayNG](https://github.com/2dust/v2rayNG) | `V2rayng` | incomplete | 2.3.15 | 10 | not confirmed unchanged | `b7dc883e7678d6c618569e48a1c8c267a134a75f8bcb763510c8bffb3b90b077` |
| `vlessforu` | vlessforu | [bobrinaw/vlessforu](https://github.com/bobrinaw/vlessforu) | — | incomplete | Client | 1 | not confirmed unchanged | `87891028706cce51d6c96cd4e883dd11cbee43d3ac0b421e74bf6bc93a842956` |
| `warpscanner-android-gui` | WarpScanner-android-GUI | [arshiacomplus/WarpScanner-android-GUI](https://github.com/arshiacomplus/WarpScanner-android-GUI) | — | incomplete | v0.1.3 | 1 | not confirmed unchanged | `966b8ad4644fffe6414e3d478bd82b2c1e6cdf364711fa181818964cf95c27b1` |
| `wgtunnel` | Wgtunnel android | [wgtunnel/wgtunnel](https://github.com/wgtunnel/wgtunnel) | — | incomplete | 5.12.0 | 6 | not confirmed unchanged | `5204d82e766e8aa14dcbb06dc70aebae2bdd812d4d6203cd521a8a685d7d3d80` |
| `zedsecure` | ZedSecure | [CluvexStudio/ZedSecure](https://github.com/CluvexStudio/ZedSecure) | `Zedsecure.Idolteam` | incomplete | v3.2.0 | 5 | not confirmed unchanged | `38cecf37c0b99c78901f8fd42bbfa1f07f525e46ce5f661ec141d69a8d2ef77f` |

## Required approval before enrollment

1. Confirm the repository is the publisher's official repository, not merely a catalog-provided URL.
2. Confirm the package ID against the publisher's source and release build configuration.
3. Obtain publisher-controlled confirmation of the certificate fingerprint (for example, a published signing-certificate digest or a separately authenticated statement).
4. Review signing-key rotation policy and whether the same key is expected across all release channels.
5. Only after independent owner review, add the fingerprint to `scanner-config/trusted-apk-signers.json` with evidence URL and review date.

Do not copy this candidate inventory directly into the trusted signer baseline. No entry in this report changes installation behavior or blocks installation.
## Cross-repository fingerprint collision requiring review

The same verified certificate fingerprint was observed for two separate catalog repositories: `wgtunnel/android` and `wgtunnel/wgtunnel` (`5204d82e766e8aa14dcbb06dc70aebae2bdd812d4d6203cd521a8a685d7d3d80`). The package identity is incomplete for both entries in the current snapshot. This may reflect a shared publisher/signing key, but repository ownership and package IDs must be independently confirmed before either entry is considered for enrollment. Do not treat the shared fingerprint as proof that both repositories are official or related.


## Independent publisher evidence review — 2026-12-15

### Result

**No candidate met the enrollment requirement in this review.** The public sources checked establish project/release identity for several apps, but none of the reviewed publisher-controlled sources exposed a signing-certificate SHA-256 fingerprint that could be independently compared with the APK signer fingerprint in the catalog. Therefore, zero fingerprints are approved for the trusted baseline.

Important distinction: a GitHub Release asset digest such as `sha256:...` is the SHA-256 of the complete APK file, not the SHA-256 fingerprint of the X.509 signing certificate. These values are not interchangeable. Google documents certificate fingerprint extraction from the signed APK or original keystore; the publisher must separately provide an authenticated expected value to establish that the signer belongs to them.

### Per-project evidence matrix

| Candidate | Publisher-controlled evidence checked | Finding | Enrollment decision |
|---|---|---|---|
| Hiddify | [Official repository README](https://github.com/hiddify/hiddify-app), [official website](https://hiddify.com/), [official v5.9.15 release](https://github.com/hiddify/hiddify-app/releases/tag/v5.9.15) | Official app identity and package `app.hiddify.com` are supported by the project README/Google Play link. No Android signing-certificate fingerprint was found in the reviewed public material. | Not verified |
| Firefox Spider VPN | [Official repository README](https://github.com/ppj30088-hash/firefox-spider-vpn), [v1.2.0 release](https://github.com/ppj30088-hash/firefox-spider-vpn/releases/tag/v1.2.0) | Project explicitly states it is unofficial and not affiliated with Mozilla. A third-party app catalog reports a matching-looking signer fingerprint, but that is not publisher-controlled proof. | Not verified |
| FoxyVPN | [Official repository README](https://github.com/Vauth/FoxyVPN), [v2.0.5 release](https://github.com/Vauth/FoxyVPN/releases/tag/v2.0.5) | README describes it as an unofficial Firefox VPN client. No publisher-published Android signer fingerprint found. | Not verified |
| Arman VPN Client | [Official repository README](https://github.com/armanlife/arman-vpn-client), [v1.0.24 release](https://github.com/armanlife/arman-vpn-client/releases/tag/v1.0.24) | README explicitly identifies it as an independent/unofficial project. Release lists APK file SHA-256 checksums; these are whole-file hashes, not signing-certificate fingerprints. | Not verified |
| CCloud | [Repository](https://github.com/code3-dev/CCloud), [v2.0.0 release](https://github.com/code3-dev/CCloud/releases/tag/v2.0.0) | Release asset and digest are visible, but a publisher README or certificate fingerprint statement was not located in the reviewed default-branch material. | Not verified |
| FG Mobile | [Official repository README](https://github.com/Freedom-Guard/FG_MOBILE), [v12.0.3 release](https://github.com/Freedom-Guard/FG_MOBILE/releases/tag/v12.0.3) | Project identity and release assets are visible. README points users to a GitLab Releases URL while the candidate source is GitHub; this distribution-channel discrepancy should be clarified. No certificate fingerprint found. | Not verified |
| ProxyCloud | [Repository](https://github.com/code3-dev/ProxyCloud), [v3.9.0 release](https://github.com/code3-dev/ProxyCloud/releases/tag/v3.9.0) | Release assets and whole-file digests are visible; no publisher-controlled signing-certificate fingerprint located. | Not verified |
| purvpn | [Official repository README](https://github.com/davudsedft/purvpn), [17.0.5 release](https://github.com/davudsedft/purvpn/releases/tag/17.0.5) | Project description and release are visible; no independently published expected certificate fingerprint found. | Not verified |
| Defyx VPN | [Official repository README](https://github.com/UnboundTechCo/defyxVPN), [official download page](https://unboundtech.de/defyx/download), [Google Play listing](https://play.google.com/store/apps/details?id=de.unboundtech.defyxvpn), [v5.17.4 release](https://github.com/UnboundTechCo/defyxVPN/releases/tag/v5.17.4) | Repository, download page, and Play package identity align. No publisher-published certificate fingerprint found in reviewed sources. | Not verified |
| OmidVPN | [Repository](https://github.com/code3-dev/OmidVPN), [v1.0.5 release](https://github.com/code3-dev/OmidVPN/releases/tag/v1.0.5) | Release assets and whole-file digests are visible; no publisher-controlled certificate fingerprint located. Release is older than the other reviewed releases. | Not verified |
| Sound Center | [Repository](https://github.com/Azare77/sound_center), [v1.3.0 release](https://github.com/Azare77/sound_center/releases/tag/v1.3.0) | Release assets and whole-file digests are visible; no publisher-controlled signing-certificate fingerprint located. | Not verified |

### Evidence standard and next action

Google's Android documentation explains that the signing-certificate SHA-256 can be extracted with `apksigner verify --print-certs <app.apk>`, and that the expected app-signing certificate can be obtained from Play Console. For a trustworthy enrollment, the publisher should publish the expected certificate fingerprint in an official repository/website, provide it through a separately authenticated channel, or provide a verifiable Play App Signing certificate record. A checksum of the APK file alone does not satisfy this requirement.

Sources:
- Android Developers — [Sign your app](https://developer.android.com/studio/publish/app-signing)
- Google Play Console Help — [Obtaining your app's SHA-256 certificate fingerprint](https://support.google.com/googleplay/android-developer/answer/16641489)
- Mozilla's official VPN installation guide demonstrates the appropriate pattern of publishing an expected APK signing-certificate fingerprint and asking users to compare it with `apksigner` output: [mozilla-mobile/mozilla-vpn-client INSTALLING.md](https://github.com/mozilla-mobile/mozilla-vpn-client/blob/main/INSTALLING.md).

**Policy outcome:** leave `scanner-config/trusted-apk-signers.json` empty. Do not infer publisher ownership from an APK's self-contained signature, GitHub account ownership alone, a third-party app catalog, or an APK file checksum.
