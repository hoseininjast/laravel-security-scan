<?php

namespace App\Repositories;

use App\Models\Post;
use Illuminate\Support\Facades\DB;

class PostRepository
{
    public function search(string $term, string $sort, string $column)
    {
        return Post::query()
            ->whereRaw("title LIKE '%$term%'")
            ->selectRaw('id, '.$column)
            ->orderByRaw(sprintf('%s DESC', $sort))
            ->get();
    }

    public function count(string $status)
    {
        return DB::select("SELECT COUNT(*) FROM posts WHERE status = '{$status}'");
    }

    public function total(string $expr)
    {
        return DB::raw('SUM('.$expr.')');
    }
}
