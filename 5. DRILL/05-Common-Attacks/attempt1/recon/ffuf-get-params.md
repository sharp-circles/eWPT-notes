# FFUF Report

  Command line : `ffuf -u http://meta2/mutillidae/index.php?page=login.php&amp;FUZZ=test -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -mc all -ac -t 5 -o recon/ffuf-get-params -of all`
  Time: 2026-12-04T15:54:10&#43;01:00

  | FUZZ | URL | Redirectlocation | Position | Status Code | Content Length | Content Words | Content Lines | Content Type | Duration | ResultFile | ScraperData | Ffufhash
  | :- | :-- | :--------------- | :---- | :------- | :---------- | :------------- | :------------ | :--------- | :----------- | :------------ | :-------- |
  | page | http://meta2/mutillidae/index.php?page=login.php&amp;page=test |  | 3976 | 200 | 21713 | 932 | 515 | text/html | 47.877389ms |  |  | 73ebef88
  