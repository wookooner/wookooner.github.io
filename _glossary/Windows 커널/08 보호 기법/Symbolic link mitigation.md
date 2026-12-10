---
title: "심볼릭 링크 샌드박스 완화"
ko: "Symbolic link mitigation"
kind: mitigation
aliases: ["Symbolic link mitigation", "Sandbox symbolic link mitigation", "SANDBOX_FLAG"]
summary: "Windows 10에 추가된 완화. 샌드박스에서 만든 Object Manager 심볼릭 링크는 샌드박스가 아닌 호출자가 따라가지 않는다."
defined_in: "ntoskrnl.exe · ObpParseSymbolicLink (Project Zero 글의 의사코드에선 SANDBOX_FLAG)"
related: ["[[Symbolic link]]", "[[RtlIsSandboxedToken]]", "[[Parse procedure]]", "[[AppContainer]]", "[[Integrity level]]", "[[Shadow object directory]]"]
status: draft
---

## 어떻게 쓰이나

- 샌드박스(낮은 무결성, [[AppContainer]] 등) 프로세스가 만든 심볼릭 링크 객체에 표시가 붙는다.
- 이름 조회 중 `ObpParseSymbolicLink`가 이 표시를 보면 [[RtlIsSandboxedToken]]으로 호출자를 검사한다. 호출자가 샌드박스가 아니면(= 더 특권) `STATUS_OBJECT_NAME_NOT_FOUND`를 돌려준다.
- 목적: 덜 신뢰된 쪽이 놓은 링크로 특권 프로세스의 경로를 리다이렉트하는 공격을 막는다.

## 헷갈리는 점

- 판단은 넘겨받은 `AccessMode` 기준이다. 커널이 `IO_NO_PARAMETER_CHECKING`으로 KernelMode를 넘기면, 샌드박스 스레드의 요청인데도 "특권 호출자"로 보고 링크를 거부한다. 이 현상이 [[Access mode mismatch]] 발견의 단서였다.
- 이건 Object Manager 심볼릭 링크 얘기다. NTFS 심볼릭 링크·마운트 포인트는 [[Reparse point]]이고 제한이 따로 있다.

## 확인 방법

- 참고: Project Zero, "Windows 10^H^H Symbolic Link Mitigations" (2015-08).
