---
title: "CmGetBoundTransaction"
ko: "연결된 트랜잭션 조회"
kind: function
summary: "CmGetBoundTransaction 루틴은 지정된 레지스트리 키 객체에 연결된 트랜잭션이 있으면 그 트랜잭션을 나타내는 트랜잭션 객체에 대한 포인터를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmgetboundtransaction"
---

## 공식 설명

> The CmGetBoundTransaction routine returns a pointer to the transaction object that represents the transaction, if any, that is associated with a specified registry key object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Cookie` | in | The cookie value that the driver previously obtain by calling CmRegisterCallback or CmRegisterCallbackEx. |  |
| `Object` | in | The pointer value that the driver's RegistryCallback callback routine received in one of the REG_XXX_KEY_INFORMATION structures. |  |

## 반환값

CmGetBoundTransaction returns a pointer to a transaction object, if the key object that the Object parameter specifies is associated with a transaction.

## 출처

- Microsoft Learn: [CmGetBoundTransaction](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmgetboundtransaction)
