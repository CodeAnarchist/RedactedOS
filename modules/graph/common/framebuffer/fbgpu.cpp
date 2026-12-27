#include "fbgpu.hpp"
#include "std/std.h"
#include "console/kio.h"
#include "memory/page_allocator.h"
#include "utils/cursor/cursor_manager.h"
#include "input/input_dispatch.h"

void FBGPUDriver::flush(){
    if (cursor_enabled && !cursor_ready) {
        gpu_point pos = get_mouse_pos();
        update_cursor(pos.x, pos.y, false);
    }
    restore_below_cursor();
    if (ctx.full_redraw) {
        uint32_t* tmp = back_framebuffer;
        back_framebuffer = framebuffer;
        framebuffer = tmp;
        update_gpu_fb();
        memcpy(back_framebuffer, framebuffer, framebuffer_size);
        ctx.fb = (uint32_t*)back_framebuffer;
        ctx.dirty_count = 0;
        ctx.full_redraw = false;
        draw_cursor();
        return;
    }
    
    volatile uint32_t* fb = (volatile uint32_t*)framebuffer;
    volatile uint32_t* bfb = (volatile uint32_t*)back_framebuffer;
    
    for (uint32_t i = 0; i < ctx.dirty_count; i++) {
        gpu_rect r = ctx.dirty_rects[i];
        
        for (uint32_t y = 0; y < r.size.height; y++) {
            uint32_t dest_y = r.point.y + y;
            if (dest_y >= screen_size.height) break;
            
            uint32_t* dst = (uint32_t*)&fb[dest_y * (stride / bpp) + r.point.x];
            uint32_t* src = (uint32_t*)&bfb[dest_y * (stride / bpp) + r.point.x];
            
            uint32_t copy_width = r.size.width;
            if (r.point.x + copy_width > screen_size.width)
                copy_width = screen_size.width - r.point.x;
            
            memcpy(dst, src, copy_width * sizeof(uint32_t));
        }
    }
    
    ctx.full_redraw = false;
    ctx.dirty_count = 0;
    draw_cursor();
}

void FBGPUDriver::setup_cursor(){
    get_cursor();
}

void FBGPUDriver::restore_below_cursor(){
    if (cursor_updated && !ctx.full_redraw){
        i32 x = cursor_x + drawn_cursor_offset.x;
        i32 overfx = 0;
        if (x < 0){
            overfx = x;
            x = 0;
        }
        i32 y = cursor_y + drawn_cursor_offset.y;
        i32 overfy = 0;
        if (y < 0){
            overfy = y;
            y = 0;
        }
        if (overfx > -CURSOR_WIDTH && overfy > -CURSOR_HEIGHT) mark_dirty(&ctx, x, y, CURSOR_WIDTH+overfx, CURSOR_HEIGHT+overfy);
    }
    cursor_updated = false;
}

void FBGPUDriver::update_cursor(uint32_t x, uint32_t y, bool full){
    if (!cursor_enabled) return; 
    restore_below_cursor();
    cursor_x = x;
    cursor_y = y;
    cursor_ready = true;
    if (full) flush();
}

void FBGPUDriver::draw_cursor(){
    if (!cursor_enabled || !cursor_ready) return;
    draw_ctx cursor_ctx = get_cursor_for_state(cursor_pressed);
    drawn_cursor_offset = cursor_offset;
    for (i32 cy = 0; cy < CURSOR_HEIGHT; cy++){
        for (i32 cx = 0; cx < CURSOR_WIDTH; cx++){
            uint32_t val = cursor_ctx.fb[((cy * CURSOR_WIDTH) + cx)];
            u8 alpha = val >> 24;
            if (alpha){
                i32 x_loc = cursor_x + drawn_cursor_offset.x + cx;
                i32 y_loc = cursor_y + drawn_cursor_offset.y + cy;
                if (y_loc < 0 || y_loc >= (i32)screen_size.height || x_loc < 0 || x_loc >= (i32)screen_size.width) continue;
                uint32_t *dst = &framebuffer[(y_loc * (stride / bpp)) + x_loc];
                *dst = alpha == 0xFF ? val : pixel_blend(val, *dst);
            }
        }
    }
    cursor_updated = true;
}

void FBGPUDriver::set_cursor_pressed(bool pressed){
    cursor_pressed = pressed;
}

void FBGPUDriver::clear(color color){
    fb_clear(&ctx, color);
}

void FBGPUDriver::draw_pixel(uint32_t x, uint32_t y, color color){
    fb_draw_pixel(&ctx, x, y, color);
}

void FBGPUDriver::fill_rect(uint32_t x, uint32_t y, uint32_t width, uint32_t height, color color){
    fb_fill_rect(&ctx, x, y, width, height, color);
}

void FBGPUDriver::draw_line(uint32_t x0, uint32_t y0, uint32_t x1,uint32_t y1, color color){
    fb_draw_line(&ctx, x0, y0, x1, y1, color);
}

void FBGPUDriver::draw_char(uint32_t x, uint32_t y, char c, uint32_t scale, uint32_t color){
    fb_draw_char(&ctx, x, y, c, scale, color);
}

void FBGPUDriver::draw_string(string s, uint32_t x, uint32_t y, uint32_t scale, uint32_t color){
    fb_draw_string(&ctx, s.data, x, y, scale, color);
}

uint32_t FBGPUDriver::get_char_size(uint32_t scale){
    return fb_get_char_size(scale);
}

draw_ctx* FBGPUDriver::get_ctx(){
    return &ctx;
}

void FBGPUDriver::create_window(uint32_t x, uint32_t y, uint32_t width, uint32_t height, draw_ctx *new_ctx){
    new_ctx->fb = (uint32_t*)palloc(width * height * bpp, MEM_PRIV_SHARED, MEM_RW, true);
    new_ctx->width = width;
    new_ctx->height = height;
    new_ctx->stride = width * bpp;
}

void FBGPUDriver::resize_window(uint32_t width, uint32_t height, draw_ctx *win_ctx){
    size_t old_size = win_ctx->width * win_ctx->height * bpp;
    pfree(win_ctx->fb, old_size);
    create_window(0, 0, width, height, win_ctx);
}