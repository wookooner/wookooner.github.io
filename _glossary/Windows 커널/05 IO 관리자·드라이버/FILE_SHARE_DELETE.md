---
title: "FILE_SHARE_DELETE"
ko: "삭제 공유 허용"
kind: "constant"
aliases: []
summary: "파일이 열린 동안 다른 열기의 삭제 접근과 공존할 수 있음을 지정한다."
defined_in: "Windows 파일 접근"
related: ["[[FILE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

파일이 열린 동안 다른 열기의 삭제 접근과 공존할 수 있음을 지정한다.

## 헷갈리는 점

파일을 즉시 삭제하라는 명령이 아니다.

## 확인 방법

수집 문헌 047번(「Exploitation of a kernel pool overflow from a restrictive chunk size (CVE-2021-31969)」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).
