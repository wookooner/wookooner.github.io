---
title: "DSE"
ko: "드라이버 서명 강제"
kind: mitigation
aliases: ["Driver Signature Enforcement", "Code Integrity", "CI.dll", "g_CiOptions", "코드 무결성"]
summary: "Driver Signature Enforcement. 서명되지 않은 드라이버가 커널에 로드되지 못하게 막는 코드 무결성 검사."
defined_in: "ntoskrnl.exe + CI.dll"
related: ["[[testsigning]]", "[[HVCI]]", "[[BYOVD]]", "[[Vulnerable Driver Blocklist]]", "[[Secure Boot]]"]
status: draft
---

## 어떻게 쓰이나

- 드라이버를 로드할 때 [[ntoskrnl.exe]]가 `CI.dll`(Code Integrity)에 서명 검사를 맡긴다.
- 64비트 Windows의 기본 정책. Windows 10 1607 이후 새 드라이버는 Microsoft 서명(하드웨어 개발자 센터, WHQL·attestation)이 필요하다(Secure Boot 환경 기준, 예외 규정 있음).
- 개발·연구용으로는 [[testsigning]] 모드에서 테스트 서명 드라이버를 로드한다.

## 헷갈리는 점

- `CI.dll`의 설정 변수 `g_CiOptions`를 커널 쓰기로 바꿔 DSE를 끄는 기법이 알려져 있다. [[HVCI]]·[[KDP]] 환경에서는 이 변수가 보호된다.
- 서명만 확인하지 "취약하지 않은지"는 모른다. 서명된 취약 드라이버 → [[BYOVD]] → [[Vulnerable Driver Blocklist]].

## 확인 방법

- 이벤트 뷰어: Microsoft-Windows-CodeIntegrity/Operational 로그
