---
title: "FILE_SHARE_WRITE"
ko: "쓰기 공유 허용"
kind: "constant"
aliases: []
summary: "파일을 열 때 다른 열기에서 쓰기 접근을 공유할 수 있도록 허용한다."
defined_in: "Windows 파일 접근"
related: ["[[FILE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

파일을 열 때 다른 열기에서 쓰기 접근을 공유할 수 있도록 허용한다.

## 헷갈리는 점

현재 호출자에게 파일 쓰기 권한을 부여하는 값이 아니다.

## 확인 방법

수집 문헌 043번(「Exploiting KsecDD through Server Silos」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).
