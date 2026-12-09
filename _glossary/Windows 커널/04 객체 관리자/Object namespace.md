---
title: "객체 네임스페이스"
ko: "Object namespace"
kind: concept
aliases: ["Object namespace", "DosDevices", "GLOBAL??", "BaseNamedObjects", "Object directory"]
summary: "커널 객체 이름이 걸리는 트리 구조. \\Device, \\Driver, \\BaseNamedObjects, \\??(DosDevices) 등."
related: ["[[Symbolic link]]", "[[OBJECT_ATTRIBUTES]]", "[[WinObj]]", "[[Object Manager]]"]
status: draft
---

## 어떻게 쓰이나

- 루트 `\` 아래 디렉터리 객체들이 있다: `\Device`(장치), `\Driver`(드라이버), `\ObjectTypes`, `\BaseNamedObjects`(이름 있는 이벤트·뮤텍스 등), `\Sessions\<n>`.
- `\??`(= DosDevices)는 `C:` 같은 드라이브 문자와 [[Symbolic link|심볼릭 링크]]가 있는 곳. 사용자의 `\\.\MyDevice`가 `\??\MyDevice`로 해석된다.
- 이름 지정은 [[OBJECT_ATTRIBUTES]]의 `ObjectName`([[UNICODE_STRING]])으로 한다.

## 헷갈리는 점

- `\??`는 로그온 세션별로 따로 보일 수 있다(세션별 DosDevices). 서비스와 사용자에게 다른 링크가 보이는 경우가 있다.
- 파일 경로 `C:\Windows`도 내부적으로 `\??\C:\Windows` → `\Device\HarddiskVolumeN\Windows`로 해석된다.

## 확인 방법

- 도구: [[WinObj]]; WinDbg: `!object \`, `!object \GLOBAL??`
