#include "cursor_manager.h"
#include "syscalls/syscalls.h"
#include "files/helpers.h"
#include "image/bmp.h"
#include "draw/draw.h"
#include "graph/graphics.h"
#include "memory/page_allocator.h"
#include "exceptions/exception_handler.h"
#include "theme/theme.h"

draw_ctx current_cursor;
cursor_types current_cursor_type;
bool cursor_enabled = false;

static color* fallback_cursor;
static color fallback_tint = 0xFFFFFFFF;
static bool cursor_unavailable[cursor_count];

gpu_point cursor_offset;

gpu_point cursor_offsets[cursor_count] = {
    [cursor_crosshair] = {-32,-32}
};

char *cursor_names[] = {
    [cursor_pointer] = "pointer.bmp",
    [cursor_crosshair] = "crosshair.bmp",
    [cursor_pencil] = "pencil.bmp",
};

#define CURSOR_DIR "/boot/redos/system/cursors"

void default_cursor(){
    switch_cursor(cursor_pointer);
    if (!current_cursor.fb) panic("failed to alloc default cursor", 0);
}

bool switch_cursor(cursor_types type){
    if (type <= cursor_invalid || type >= cursor_count) return false;
    if (current_cursor_type == type) return false;
    image_info info = {};
    void *pixels = 0;
    /*char *name = cursor_names[type];
    if (!name) {
        print("Cursor type %i not found",name);
        return false;
    }*/

    if (cursor_names[type] && !cursor_unavailable[type]) {
        string s = string_format("%s/%s",CURSOR_DIR, cursor_names[type]);
        if (s.data) {
            pixels = load_bmp(s.data, &info);
            string_free(s);
        }
        if (pixels && (info.width != CURSOR_WIDTH || info.height != CURSOR_HEIGHT)){ 
            print("[CURSOR error] wrong cursor size %ix%i, expected %ix%i",info.width,info.height,CURSOR_WIDTH,CURSOR_HEIGHT);
            release(pixels);
            pixels = 0;
        }
        cursor_unavailable[type] = !pixels;
    }
    if (!pixels && !fallback_cursor){
        fallback_cursor = palloc(CURSOR_WIDTH * CURSOR_HEIGHT * sizeof(color), MEM_PRIV_KERNEL, MEM_RW, true);
        if (!fallback_cursor) return false;
    }
    if (current_cursor.fb && current_cursor.fb != fallback_cursor) release(current_cursor.fb);
    current_cursor = buffer_to_draw_ctx(pixels ? pixels : fallback_cursor, CURSOR_WIDTH, CURSOR_HEIGHT);
    if (!pixels) fb_draw_cursor(&current_cursor, fallback_tint);
    cursor_offset = cursor_offsets[pixels ? type : cursor_pointer];
    current_cursor_type = type;
    return true;
}

void print_cursor(const char *dir, const char *name){
    print("%s",name);
}

void list_cursors(){
    traverse_directory(CURSOR_DIR, false, print_cursor);
}

bool cursor_is_fallback() {
    return fallback_cursor && current_cursor.fb == fallback_cursor;
}

draw_ctx get_cursor_for_state(bool pressed){
    draw_ctx ctx = get_cursor();
    color tint = pressed ? system_theme.cursor_color_selected : system_theme.cursor_color_deselected;
    if (cursor_is_fallback() && fallback_tint != tint) {
        fb_draw_cursor(&ctx, tint);
        fallback_tint = tint;
    }
    return ctx;
}

draw_ctx get_cursor(){
    return get_resized_cursor(CURSOR_WIDTH,CURSOR_HEIGHT);
}

draw_ctx get_resized_cursor(int width, int height){
    if (!current_cursor.fb) default_cursor();
    if (width != CURSOR_WIDTH || height != CURSOR_HEIGHT){
        //resize
        print("[CURSOR implementation error] resizing cursors not supported");
    }
    return current_cursor;
}
