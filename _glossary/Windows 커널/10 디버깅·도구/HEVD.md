---
title: "HEVD"
ko: "학습용 취약 드라이버"
kind: tool
aliases: ["HackSys Extreme Vulnerable Driver", "HackSysExtremeVulnerableDriver"]
summary: "HackSys Extreme Vulnerable Driver. 커널 취약점 유형을 일부러 넣어 둔 학습용 Windows 드라이버."
defined_in: "오픈소스 프로젝트 (hacksysteam, GitHub)"
related: ["[[IOCTL]]", "[[testsigning]]", "[[WinDbg]]", "[[Pool overflow]]", "[[Use-after-free]]"]
status: draft
---

## 어떻게 쓰이나

- 들어 있는 유형(예): 스택 오버플로, [[Pool overflow]], [[Use-after-free]], [[Type confusion]], [[Integer overflow]], [[Uninitialized memory]], [[Null pointer dereference]], [[Arbitrary read-write|Arbitrary read/write]], [[Double fetch]].
- 각 취약점이 [[IOCTL]] 하나에 대응한다. 소스가 공개되어 있어 "취약한 코드 / 고친 코드"를 나란히 볼 수 있다.
- 격리된 VM에서 [[testsigning]]을 켜고 로드해 [[WinDbg]]로 따라가며 공부한다.

## 헷갈리는 점

- **일부러 취약한 드라이버다.** 실제 사용 PC나 네트워크에 연결된 일반 환경에 설치하지 않는다.
- 실제 제품 드라이버는 HEVD처럼 버그가 한 IOCTL에 깔끔하게 모여 있지 않다. 분석 흐름 연습용으로 생각한다.
