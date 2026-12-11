---
title: "보안 설명자"
ko: "Security descriptor"
kind: struct
aliases: ["Security descriptor", "SECURITY_DESCRIPTOR"]
summary: "객체에 붙는 보안 정보. 소유자, 그룹, DACL(누가 무엇을 할 수 있나), SACL(감사·무결성 레이블)을 담는다."
defined_in: "Windows 보안 모델 · winnt.h"
related: ["[[SID]]", "[[Access check]]", "[[Integrity level]]", "[[TOKEN]]", "[[ACL]]", "[[DACL]]", "[[SACL]]", "[[SDDL]]"]
status: draft
---

## 어떻게 쓰이나

- DACL = ACE(Access Control Entry)의 목록. 각 ACE는 "이 [[SID]]에게 이 권한을 허용/거부".
- SACL에는 감사 규칙과 [[Integrity level|무결성 레이블]](Mandatory Label)이 들어간다.
- SDDL 문자열로 적는다: `D:P(A;;GA;;;SY)(A;;GA;;;BA)` = SYSTEM·Administrators에게 모든 권한.
- 드라이버 장치의 보안은 `IoCreateDeviceSecure`의 SDDL이나 INF로 지정. → [[IoCreateDevice]]

## 헷갈리는 점

- **DACL이 NULL** = 모두에게 모든 권한. **빈 DACL** = 아무도 접근 불가. 둘은 정반대다.
- ACE 순서가 중요하다. 거부 ACE가 앞에 와야 한다(표준 순서).

## 확인 방법

- 명령: `icacls`, `accesschk`(Sysinternals); WinDbg: `!sd <주소>`
