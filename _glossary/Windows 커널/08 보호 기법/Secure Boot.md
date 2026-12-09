---
title: "Secure Boot"
ko: "보안 부팅"
kind: mitigation
aliases: ["UEFI Secure Boot", "보안 부팅"]
summary: "UEFI 펌웨어가 부트로더부터 서명을 확인해, 부팅 과정에 변조된 코드가 끼어들지 못하게 하는 기능."
related: ["[[DSE]]", "[[testsigning]]", "[[Kernel debug settings]]"]
status: draft
---

## 어떻게 쓰이나

- 펌웨어 → `bootmgfw.efi` → `winload.efi` → 커널·부팅 드라이버 순으로 서명을 확인한다.
- 부트킷(부팅 단계에서 커널을 바꾸는 악성코드)을 막는다.
- Secure Boot가 켜져 있으면 [[testsigning]]·커널 디버깅 같은 BCD 설정을 켤 수 없다(정책으로 막힘).

## 헷갈리는 점

- 커널 연구용 VM에서는 Secure Boot를 끄고 testsigning·디버깅을 켜는 경우가 많다. 그 VM은 실제 환경과 보호 상태가 다르다는 점을 기록해 둔다.

## 확인 방법

- `msinfo32`의 "보안 부팅 상태", PowerShell `Confirm-SecureBootUEFI`
