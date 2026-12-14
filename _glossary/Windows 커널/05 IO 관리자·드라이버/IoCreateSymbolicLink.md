---
title: "IoCreateSymbolicLink"
ko: "심볼릭 링크 만들기"
kind: function
summary: "\\??\\이름 → \\Device\\이름 심볼릭 링크를 만들어 사용자 모드가 장치를 열 수 있게 하는 함수."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[Symbolic link]]", "[[IoCreateDevice]]", "[[CreateFile]]"]
status: draft
---

## 어떻게 쓰이나

- `IoCreateSymbolicLink(&LinkName /* \??\X */, &DeviceName /* \Device\X */);`
- 이후 사용자 모드에서 `CreateFileW(L"\\\\.\\X", ...)`로 연다. → [[CreateFile]]
- 언로드 시 `IoDeleteSymbolicLink`.

## 헷갈리는 점

- 링크 이름은 드라이버 리버싱에서 가장 먼저 찾는 문자열이다(어떤 이름으로 열 수 있는지).

## 공식 레퍼런스 (Microsoft Learn)

> The IoCreateSymbolicLink routine sets up a symbolic link between a device object name and a user-visible name for the device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SymbolicLinkName` | in | Pointer to a buffered Unicode string that is the user-visible name. |  |
| `DeviceName` | in | Pointer to a buffered Unicode string that is the name of the driver-created device object. |  |

### 반환값

IoCreateSymbolicLink returns STATUS_SUCCESS if the symbolic link object was created.

### 출처

- Microsoft Learn: [IoCreateSymbolicLink](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatesymboliclink)
