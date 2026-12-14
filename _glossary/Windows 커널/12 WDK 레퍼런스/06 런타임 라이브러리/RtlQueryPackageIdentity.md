---
title: "RtlQueryPackageIdentity"
ko: "패키지 ID 조회"
kind: function
summary: "ntifs.h에 선언된 함수."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlQueryPackageIdentityEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlquerypackageidentity"
---

## 공식 설명

> RtlQueryPackageIdentity

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 8 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `TokenObject` |  |  |  |
| `PackageFullName` |  |  |  |
| `PackageSize` |  |  |  |
| `AppId` |  |  |  |
| `AppIdSize` |  |  |  |
| `Packaged` |  |  |  |

## 반환값

RtlQueryPackageIdentity returns STATUS_SUCCESS upon successful completion; otherwise it returns a code such as one of the following. | Error Code | Meaning | | ---------- | ------- | | STATUS_INVALID_PARAMETER | A parameter contains an invalid value; for example, a size value was not provided for…

## 출처

- Microsoft Learn: [RtlQueryPackageIdentity](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlquerypackageidentity)
