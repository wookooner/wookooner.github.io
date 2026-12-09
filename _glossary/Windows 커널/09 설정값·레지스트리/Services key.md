---
title: "Services 레지스트리 키"
ko: "Services key"
kind: setting
aliases: ["Services key", "HKLM\\SYSTEM\\CurrentControlSet\\Services", "sc create", "sc start", "ImagePath", "NtLoadDriver"]
summary: "HKLM\\SYSTEM\\CurrentControlSet\\Services. 드라이버와 서비스의 등록 정보(종류, 시작 방식, 파일 경로)가 있는 곳."
defined_in: "레지스트리 · SYSTEM 하이브"
related: ["[[Driver]]", "[[DriverEntry]]", "[[Registry hive]]", "[[Privilege]]"]
status: draft
---

## 어떻게 쓰이나

- 서비스 이름마다 하위 키가 있다: `HKLM\SYSTEM\CurrentControlSet\Services\<이름>`.
- 드라이버 등록·시작: `sc create <이름> type= kernel binPath= C:\path\x.sys` → `sc start <이름>` (`type=` 뒤 공백 필요). 정지·삭제: `sc stop`, `sc delete`.
- 드라이버의 [[DriverEntry]] 두 번째 인자 `RegistryPath`가 이 키를 가리킨다. 드라이버 설정을 하위 `Parameters` 키에 두기도 한다.

## 주요 값

| 값 | 뜻 |
|---|---|
| `Type` | 1 = 커널 드라이버, 2 = 파일 시스템 드라이버, 0x10 = 독립 프로세스 서비스, 0x20 = 공유 프로세스 서비스 |
| `Start` | 0 = Boot, 1 = System, 2 = Automatic, 3 = Manual(요청 시), 4 = Disabled |
| `ImagePath` | 실행 파일·드라이버 경로 |
| `ErrorControl` | 시작 실패 시 처리 수준 |

## 헷갈리는 점

- 드라이버 로드(`NtLoadDriver`)에는 `SeLoadDriverPrivilege`가 필요하다. 관리자만 가진다. → [[Privilege]]
- 서비스 키의 권한이 느슨해서 일반 사용자가 `ImagePath`를 바꿀 수 있으면 [[LPE|권한 상승]] 취약점이 된다.
- `CurrentControlSet`은 실제로는 `ControlSet001` 등을 가리키는 링크다.
