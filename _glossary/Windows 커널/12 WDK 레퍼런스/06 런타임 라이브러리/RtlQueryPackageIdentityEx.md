---
title: "RtlQueryPackageIdentityEx"
ko: "패키지 ID 조회(확장)"
kind: function
summary: "RtlQueryPackageIdentityEx는 연결된 전체 패키지 이름을 반환한다. 선택적으로 패키지 상대 애플리케이션 이름과 애플리케이션이 패키지된 것으로 간주되는지 여부도 반환할 수 있다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlquerypackageidentityex"
---

## 공식 설명

> RtlQueryPackageIdentityEx returns the associated full package name. It can optionally also return the package relative application name, and whether an application is considered packaged.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 8.1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `TokenObject` |  |  |  |
| `PackageFullName` |  |  |  |
| `PackageSize` |  |  |  |
| `AppId` |  |  |  |
| `AppIdSize` |  |  |  |
| `DynamicId` |  |  |  |
| `Flags` |  |  |  |

## 반환값

RtlQueryPackageIdentityEx returns STATUS_SUCCESS upon successful completion; otherwise it returns a code such as one of the following. | Error Code | Meaning | | ---------- | ------- | | STATUS_INVALID_PARAMETER | A parameter contains an invalid value; for example, a size value was not provided…

## 출처

- Microsoft Learn: [RtlQueryPackageIdentityEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlquerypackageidentityex)
