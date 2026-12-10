<?php

namespace App\Repositories;

use App\Models\Post;
use Illuminate\Support\Facades\DB;

class PostRepository
{
    public function search(string $term, int $limit, array $ids)
    {
        return Post::query()
            ->whereRaw('title LIKE ?', ['%'.$term.'%'])
            ->whereRaw('id IN ('.implode(',', array_fill(0, count($ids), '?')).')', $ids)
            ->selectRaw('id, '.Post::CREATED_AT)
            ->orderByRaw('created_at DESC LIMIT '.(int) $limit)
            ->get();
    }

    public function count()
    {
        return DB::select('SELECT COUNT(*) FROM posts WHERE status = ?', ['published']);
    }
}
